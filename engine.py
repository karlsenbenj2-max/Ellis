# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis scanning engine.

Judges files by reading them. It never runs, opens with an app, or extracts anything to disk.
Every analyser adds (points, reason) pairs; finalize() turns them into a 0-100 score and a
Low / Medium / High / Critical level.
"""
import os, re, io, sys, math, mmap, json, time, zlib, struct, bisect, shutil, hashlib, zipfile, gzip, bz2, lzma, tarfile
import collections, itertools, subprocess, datetime, tempfile, threading, urllib.request, urllib.parse
import elevate as V
import diskimage
import seal
IS_WINDOWS = os.name == 'nt'
try:
    import wintrust as WT                    # in-process Authenticode checks (offline)
except Exception:                           # pragma: no cover - broken ctypes: PowerShell fallback
    WT = None
if not IS_WINDOWS:
    WT = None                               # ellis-scan on Linux and macOS: Authenticode can't be checked there
NOWIN = 0x08000000 if IS_WINDOWS else 0     # CREATE_NO_WINDOW for helper processes (Windows only)
KB, MB, GB = 1024, 1024 ** 2, 1024 ** 3
HOME = os.path.expanduser('~')
APP_NAME = 'Ellis'
def _data_dir():
    """Where Ellis keeps its data. On Windows the Ellis folder in %LOCALAPPDATA%, as always. ellis-scan on Linux and macOS uses the
    usual per-user data folder there. ELLIS_DATA_DIR overrides both (used by the tests)."""
    if os.environ.get('ELLIS_DATA_DIR'):
        return os.environ['ELLIS_DATA_DIR']
    if IS_WINDOWS:
        return os.path.join(os.environ.get('LOCALAPPDATA') or HOME, APP_NAME)
    if sys.platform == 'darwin':
        return os.path.join(HOME, 'Library', 'Application Support', APP_NAME)
    return os.path.join(os.environ.get('XDG_DATA_HOME') or os.path.join(HOME, '.local', 'share'), 'ellis')


APP_DIR = _data_dir()
OLD_APP_DIRS = [os.path.join(os.environ.get('LOCALAPPDATA') or HOME, n) for n in ('Port' + 'cullis', 'Guardian')]  # earlier names, newest first
OLD_APP_DIR = next((d for d in OLD_APP_DIRS if os.path.isdir(d)), OLD_APP_DIRS[0])
QDIR = os.path.join(APP_DIR, 'Quarantine')
MIGRATED_MARK = os.path.join(APP_DIR, '.copied-from-earlier-name')


def migrate_old_data():
    """One-time COPY of the data folder from an earlier name (Ellis, or Guardian before it) (settings, quarantine, hardening backup, logs, IOCs).
    Runs only when the new folder has no settings.json and has not been filled before. The old folder is never
    moved or changed. Returns True if anything was copied."""
    if not IS_WINDOWS or os.environ.get('ELLIS_DATA_DIR'):
        return False                # the earlier names were Windows-only; never copy ~/Guardian on Linux or macOS
    if os.path.isfile(os.path.join(APP_DIR, 'settings.json')) or os.path.exists(MIGRATED_MARK) or not os.path.isdir(OLD_APP_DIR):
        return False
    import shutil
    os.makedirs(APP_DIR, exist_ok=True)
    try:
        shutil.copytree(OLD_APP_DIR, APP_DIR, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns('selftest', '__pycache__', 'crash.log', 'smoke.txt', 'webview'))
    except (OSError, shutil.Error):
        pass                        # copy what we can; a locked file must not stop the app starting
    try:
        with open(MIGRATED_MARK, 'w', encoding='utf-8') as f:
            f.write(f'Copied from {OLD_APP_DIR} on {datetime.datetime.now():%Y-%m-%d %H:%M}. The old folder was left as it was.\n')
    except OSError:
        pass
    return True


MIGRATED = migrate_old_data()
os.makedirs(APP_DIR, exist_ok=True)

LEVELS = ['low', 'medium', 'high', 'critical']

# ----------------------------------------------------------------------------- file-type groups
EXEC = set('exe dll scr com pif cpl msi msp msix msixbundle appx appxbundle sys ocx drv efi xll'.split())
SCRIPT = set('ps1 psm1 psd1 bat cmd vbs vbe js jse mjs wsf wsh hta py pyw reg jar scf inf sct wsc chm '
             'appinstaller search-ms library-ms searchconnector-ms settingcontent-ms'.split())
# Text files that open in a Windows tool and can make it run or fetch something. They are read by their own small
# rules (analyze_launcher_file); they are not "dangerous" types, because an ordinary one is harmless.
LAUNCHER = set('msc rdp iqy slk application appref-ms jnlp theme diagcab'.split())
SHORTCUT = set('lnk url website'.split())
ARCHIVE = set('zip gz tgz bz2 xz txz tar 7z rar cab iso img ima vfd vhd vhdx one eml asar'.split())
RAW_DISK_EXT = set('img ima vfd flp dd raw dsk bin'.split())       # names disk-copying tools give a bare disk
WEB = set('html htm shtml xhtml svg mht mhtml'.split())
OFFICE = set('doc docm docx dot dotm xls xlsm xlsx xlsb xlt xltm ppt pptm pptx potm rtf'.split())
DANGEROUS = EXEC | SCRIPT | SHORTCUT
INTERESTING_EXT = DANGEROUS | ARCHIVE | WEB | OFFICE | LAUNCHER | {'pdf'}
LOOKS_HARMLESS = set('pdf doc docx xls xlsx ppt pptx txt rtf jpg jpeg png gif bmp webp mp3 mp4 mov avi mkv wav csv'.split())
PE_OK_EXT = set('exe dll sys scr com cpl ocx drv efi xll node pyd mui bin dat tmp ax tlb winmd api asi pak '
                'acm tsp ime flt mun rll'.split())
TEMP_DL = ('.crdownload', '.part', '.partial', '.download', '.tmp', '.opdownload', '.!ut', '.aria2')

BAD_TLDS = set('cfd top xyz zip mov click icu shop sbs lol rest monster cyou bond buzz quest cam su tk ml ga cf gq '
               'pw kim country work fit beauty hair skin makeup boats autos lat best bar cfd online site website '
               'space fun store pics'.split())
ABUSED_HOSTS = ('cdn.discordapp.com', 'media.discordapp.net', 'mediafire.com', 'mega.nz', 'dropbox', 'gofile.io',
                'transfer.sh', 'pixeldrain', 'drive.google.com', 'drive.usercontent.google.com', 'catbox.moe',
                'qu.ax', 'tmpfiles.org', 'anonfiles', 'bitbucket.org', 'files.fm', 'sendspace', 'workupload',
                'dosya.co', 'krakenfiles', 'telegra.ph', '4shared', 'zippyshare')
BRANDS = ('gskill', 'g-skill', 'microsoft', 'windows', 'google', 'nvidia', 'steam', 'valve', 'discord', 'roblox',
          'minecraft', 'mojang', 'epicgames', 'paypal', 'asus', 'corsair', 'razer', 'logitech', 'obsproject',
          'adobe', 'chatgpt', 'openai', 'claude', 'anthropic', 'telegram', 'whatsapp', 'spotify', 'capcut',
          'nzxt', 'msi', 'amd', 'intel', 'apple', 'binance', 'metamask', 'exodus', 'riot', 'valorant', 'fortnite')
SIDELOAD_NAMES = set('version winmm dbghelp uxtheme cryptbase cryptsp dwmapi wtsapi32 userenv profapi dxgi d3d9 d3d11 '
                     'winhttp wininet iphlpapi mpr netapi32 secur32 sspicli wldp amsi xinput1_3 xinput1_4 msimg32 '
                     'propsys dpapi wsock32 libcurl sqlite3 vcruntime140 msvcp140'.split())
SYSTEM_PROC_NAMES = ('svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe',
                     'wininit.exe', 'explorer.exe', 'dllhost.exe', 'rundll32.exe', 'conhost.exe', 'taskhostw.exe',
                     'spoolsv.exe', 'runtimebroker.exe', 'sihost.exe', 'ctfmon.exe', 'dwm.exe', 'searchhost.exe',
                     'lsm.exe', 'wuauclt.exe', 'msedge.exe', 'chrome.exe', 'regsvr32.exe', 'cmd.exe',
                     'powershell.exe', 'notepad.exe', 'taskmgr.exe', 'mshta.exe')
# Browsers can be installed in the user folder (Chrome's per-user install, Edge Beta/Dev/Canary). There the name alone
# proves nothing: a copy signed by the browser's maker is the real one, anything else is an impostor.
BROWSER_SIGNERS = {'chrome.exe': ('google llc',), 'msedge.exe': ('microsoft corporation',)}
BROWSER_IMPOSTER = 'uses the name of a web browser'
# Big publishers, matched on the WHOLE certificate name (lower case, commas and dots dropped). A name that only
# contains one of these words ("Intel(R) Smart Sound Technology", "Microsoft Helper Ltd") is not on the list:
# anyone can buy a certificate with a familiar word in it.
TRUSTED_SIGNERS = frozenset((
    'microsoft corporation', 'microsoft windows', 'microsoft windows publisher',
    'microsoft 3rd party application component',
    'microsoft windows third party application component',
    'google llc', 'google inc', 'nvidia corporation', 'valve corp', 'valve corporation', 'intel corporation',
    'apple inc', 'adobe inc', 'adobe systems incorporated', 'mozilla corporation', 'discord inc',
    'advanced micro devices inc', 'logitech inc', 'razer usa ltd', 'corsair memory inc', 'asustek computer inc',
    'epic games inc', 'riot games inc', 'roblox corporation', 'malwarebytes inc', 'malwarebytes corporation',
    'anthropic pbc', 'openai opco llc', 'spotify ab', 'zoom video communications inc', 'oracle america inc',
    'github inc', 'mojang ab', 'electronic arts inc', 'electronic arts'))


def trusted_signer(cn):
    return ' '.join((cn or '').lower().replace(',', ' ').replace('.', ' ').split()) in TRUSTED_SIGNERS

# The starter list. An entry goes in only if LICENSES.txt says where it comes from, and if it points at the malware
# itself: not at a genuine program that the malware misused, and not at something that is random on every PC.
DEFAULT_IOCS = {
    '_note': 'Add your own known-bad hashes / names / domains here. Lower-case.',
    'sha1': [], 'sha256': [], 'md5': [],
    'names': ['picoor.exe', 'omegaregist.exe', 'telixregistry.lnk'],
    'folders': ['uartcompiler', 'techmaxlitetechsoft'],
    'domains': ['gskill.cfd'],
    'strings': ['85.217.144.130', '107.189.3.101', 'files.skyrage.de'],
}
# Entries of older versions that were wrong. Ellis copies the starter list into iocs.json when it first starts, so they
# are still in people's files, where they would now count as the user's own. load_iocs() passes over them.
WITHDRAWN_IOCS = {
    # Windows' own record of two signed programs that the G.SKILL attackers used to load their code. Twake.exe is the
    # genuine program of a file storage service: https://www.bleepingcomputer.com/news/security/
    # gskill-website-hacked-to-distribute-malware-in-software-downloads/
    'sha1': ['97c2d7409886ec46946dcea80a4777f44467d43d', '7a04822ba59d877320a7f9d8ac4619286b8d4423'],
    'names': ['twake.exe'],
    'folders': ['mtuedpsqngwomkzzsooewc'],          # a random name
    'domains': ['files.skyrage.de'],                # lost by its owners in 2023, it seems, and now parked; still in 'strings'
    'strings': ['cee79378', '035c4aa7'],            # the start of two random names Windows gave to temporary folders
}


def load_iocs():
    p = os.path.join(APP_DIR, 'iocs.json')
    if not os.path.exists(p):
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(DEFAULT_IOCS, f, indent=1)
    try:
        with open(p, encoding='utf-8') as f:
            d = json.load(f)
    except Exception:
        d = DEFAULT_IOCS
    if not isinstance(d, dict):
        d = DEFAULT_IOCS
    return {k: set(str(x).lower() for x in (d[k] if isinstance(d.get(k), list) else [])) - set(WITHDRAWN_IOCS.get(k, ()))
            for k in DEFAULT_IOCS if k != '_note'}


IOCS = load_iocs()


# ----------------------------------------------------------------------------- allow list (files and folders you trust)
# A file is allowed by its SHA-256 (so a changed file is checked again) or, if it has no fingerprint, by its path.
# A folder is allowed with everything under it. Allowed results are still analysed but reported as clean.
ALLOW_FILE = os.path.join(APP_DIR, 'allowed.json')
_allow = {'items': None, 'again': 0.0}         # again: when to try once more to read a list that could not be read
_allow_lock = threading.RLock()                # held from reading the list until it is saved


def allow_items(writing=False):
    """The list. While another program has the file open, nothing counts as allowed; with writing=True that raises
    OSError, so that a list Ellis does not know is never saved over the one on the disk."""
    with _allow_lock:
        if _allow['items'] is None:
            if not writing and time.monotonic() < _allow['again']:
                return []
            try:
                text = seal.read_own(ALLOW_FILE, 2.0 if writing else 0.3)
            except (FileNotFoundError, ValueError):
                text = ''
            except OSError:
                _allow['again'] = time.monotonic() + 3
                if writing:
                    raise
                return []
            items = []
            state = seal.check(ALLOW_FILE)
            if state == seal.CHANGED:
                # Changed by something other than Ellis: an entry here silences warnings, so the list is not used.
                # It is moved aside, not deleted, and the app tells the user where it is.
                seal.note(ALLOW_FILE, seal.set_aside(ALLOW_FILE))
            try:
                d = json.loads(text)
                items = [x for x in d if isinstance(x, dict) and x.get('kind') in ('file', 'folder')
                         and isinstance(x.get('path'), str) and x['path']] if isinstance(d, list) else []
            except (ValueError, RecursionError):
                pass
            if state == seal.CHANGED:
                items = []                      # also when it could not be moved aside
            elif state == seal.UNSEALED:
                seal.seal_now(ALLOW_FILE)
            _allow['items'] = items
        return [dict(x) for x in _allow['items']]


def _allow_save(items):
    tmp = ALLOW_FILE + '.tmp'
    data = json.dumps(items, indent=1).encode('utf-8')
    with _allow_lock:
        with open(tmp, 'wb') as f:
            f.write(data)
        seal.about_to_write(ALLOW_FILE, data)
        os.replace(tmp, ALLOW_FILE)
        _allow.update(items=[dict(x) for x in items], again=0.0)


def allow_add(kind, path, sha256='', note=''):
    """Returns the new entry, or the existing one if it is already allowed."""
    if kind not in ('file', 'folder') or not isinstance(path, str) or not path.strip():
        raise ValueError('kind must be file or folder, with a path')
    path = os.path.normpath(plain(path.strip()))
    sha256 = (sha256 or '').lower() if re.fullmatch(r'[0-9a-fA-F]{64}', sha256 or '') else ''
    with _allow_lock:
        items = allow_items(writing=True)
        for x in items:
            if x['kind'] == kind and x['path'].lower() == path.lower() and (kind == 'folder' or x.get('sha256', '') == sha256):
                return x
        x = {'id': os.urandom(4).hex(), 'kind': kind, 'path': path, 'sha256': sha256,
             'added': datetime.datetime.now().isoformat(timespec='seconds'), 'note': str(note or '')[:200]}
        _allow_save(items + [x])
        return x


def allow_remove(item_id):
    with _allow_lock:
        items = allow_items(writing=True)
        keep = [x for x in items if x.get('id') != item_id]
        if len(keep) == len(items):
            return None
        _allow_save(keep)
        return next(x for x in items if x.get('id') == item_id)


def plain(path):
    """The path without the \\\\?\\ that iter_files puts in front of names ending in a dot or a space. Windows needs it
    to open such a file; for comparing, showing in Explorer and the like it is the same place."""
    return path[4:] if path.startswith('\\\\?\\') and path[5:7] == ':\\' else path


def allowed_entry(path, sha256=''):
    pl = os.path.normpath(plain(path)).lower()
    s = (sha256 or '').lower()
    for x in allow_items():
        xp = x['path'].lower()
        if x['kind'] == 'file':
            if x.get('sha256') and s and x['sha256'] == s:
                return x
            if not x.get('sha256') and xp == pl:
                return x
        elif pl.startswith(xp.rstrip('\\') + '\\'):
            return x
    return None


def disk_path(path):
    """What on the disk a result is about. "C:\\a.zip!inner.exe" is about C:\\a.zip, but the name of a folder or file
    may hold a "!" itself, so the longest part that exists is taken."""
    i = len(path)
    while '!' in path[:i] and not os.path.exists(path[:i]):
        i = path.rfind('!', 0, i)
    return path[:i]


def apply_allow(r):
    if r['level'] == 'clean' or not allow_items():
        return
    x = allowed_entry(disk_path(r['path']), allow_id(r))
    if x and x['kind'] == 'folder' and r.get('known_malware'):
        # "Don't warn me about this folder" was never meant for a file that is on a malware list. Only allowing that
        # exact file (by its SHA-256) does that.
        add(r, 0, 'in a folder you allowed, but reported as malware, so it is still shown')
        return
    if x:
        r['allowed'] = True
        r['allowed_level'] = r['level']
        r['level'] = 'clean'
        r['verdict'] = 'Allowed by you' + (' (whole folder)' if x['kind'] == 'folder' else '')


# ----------------------------------------------------------------------------- threat lists from abuse.ch (optional)
# MalwareBazaar (malware file fingerprints) and URLhaus (links that serve malware). Both need the user's free
# abuse.ch Auth-Key. Only the lists are downloaded. abuse.ch sees the key and the internet address; nothing
# about the files on this PC is sent.
INTEL_FILE = os.path.join(APP_DIR, 'threat-lists.json')
INTEL_FEEDS = (('sha256', 'https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv', 'MalwareBazaar'),
               ('urls', 'https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv', 'URLhaus'))
# ThreatFox (the same key) adds malware hashes, links, domains and the addresses of malware control servers, each
# with the malware family's name. It is asked for the last few days through its API; the key goes in a header.
THREATFOX_API = 'https://threatfox-api.abuse.ch/api/v1/'
INTEL_KINDS = ('sha256', 'urls', 'domains', 'c2', 'family')
INTEL_KEEP_DAYS = {'sha256': 180, 'urls': 45, 'domains': 45, 'c2': 30}
INTEL_MAX = {'sha256': 300000, 'urls': 200000, 'domains': 100000, 'c2': 50000}
INTEL_DOMAINS, INTEL_C2, INTEL_FAMILY = set(), set(), {}
_FAMILY_RX = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()/+-]{0,47}')
INTEL_MIN_GAP = 10 * 60                  # abuse.ch regenerates the files every 5 minutes; never fetch more often
INTEL_HASHES, INTEL_URLS, INTEL_HOSTS = set(), set(), set()
_intel = {'meta': {}}
_intel_lock = threading.Lock()
BIG_PLATFORMS = ('github.com', 'githubusercontent.com', 'google.com', 'googleusercontent.com', 'dropbox.com',
                 'dropboxusercontent.com', 'discord.com', 'discordapp.com', 'discordapp.net', 'microsoft.com',
                 'onedrive.live.com', '1drv.ms', 'sharepoint.com', 'bitbucket.org', 'gitlab.com', 'mediafire.com',
                 'amazonaws.com', 'cloudfront.net', 'cdn.discordapp.com', 'telegram.org', 't.me', 'pastebin.com')


def _intel_read():
    """The downloaded lists. OSError: the file is there but cannot be read now, so it must not count as empty. Changed
    by something other than Ellis: not used, kept under another name (an entry added there makes Ellis quarantine that
    file, and an entry taken out hides one)."""
    try:
        text = seal.read_own(INTEL_FILE, 1.0)
        if not os.path.exists(INTEL_FILE + '.seal'):
            seal.seal_now(INTEL_FILE)               # from a version that did not seal it: taken as it is, once
        elif seal.check(INTEL_FILE) == seal.CHANGED:
            seal.note(INTEL_FILE, 'lists|' + (seal.set_aside(INTEL_FILE) or ''))
            text = ''
        d = json.loads(text)
        if isinstance(d, dict):
            out = {'meta': d.get('meta') if isinstance(d.get('meta'), dict) else {}}
            for k in INTEL_KINDS:
                out[k] = d.get(k) if isinstance(d.get(k), dict) else {}
            return out
    except (FileNotFoundError, ValueError, RecursionError):
        pass
    return dict({'meta': {}}, **{k: {} for k in INTEL_KINDS})


def _host_of(u):
    try:
        return (urllib.parse.urlsplit(u).hostname or '').lower()
    except ValueError:
        return ''


def _intel_apply(d):
    hashes = set(d['sha256'])
    urls = set(d['urls'])
    hosts = set()
    for u in urls:
        h = _host_of(u)
        if h and not any(h == b or h.endswith('.' + b) for b in BIG_PLATFORMS):
            hosts.add(h)
    INTEL_HASHES.clear(); INTEL_HASHES.update(hashes)
    INTEL_URLS.clear(); INTEL_URLS.update(urls)
    INTEL_HOSTS.clear(); INTEL_HOSTS.update(hosts)
    INTEL_DOMAINS.clear(); INTEL_DOMAINS.update(x for x in d.get('domains', {})
                                                if not any(x == b or x.endswith('.' + b) for b in BIG_PLATFORMS))
    INTEL_C2.clear(); INTEL_C2.update(d.get('c2', {}))
    INTEL_FAMILY.clear(); INTEL_FAMILY.update(d.get('family', {}))
    _intel['meta'] = dict(d['meta'])


def intel_reload():
    with _intel_lock:
        try:
            _intel_apply(_intel_read())
        except OSError:
            pass                                    # open in another program: the lists already loaded stay in use
    return len(INTEL_HASHES) + len(INTEL_URLS)


def intel_status():
    m = _intel['meta']
    return {'hashes': len(INTEL_HASHES), 'urls': len(INTEL_URLS), 'domains': len(INTEL_DOMAINS), 'c2': len(INTEL_C2),
            'updated': m.get('updated') or None,
            'checked': m.get('checked') or None, 'error': m.get('error') or '',
            'feeds': {k: {'ok': str(v.get('ok') or ''), 'error': str(v.get('error') or '')}
                      for k, v in (m.get('feeds') or {}).items() if isinstance(v, dict)}}


def _intel_rows(raw, kind, families=None):
    if raw[:2] == b'PK':                                   # zipped export
        import zipfile, io
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = [n for n in z.namelist() if not n.endswith('/')]
            raw = b''
            if names:
                if z.getinfo(names[0]).file_size > 200 * MB:
                    raise ValueError('the list is larger than expected')
                with z.open(names[0]) as zf:            # read() with a limit: the size in the header can lie
                    raw = zf.read(200 * MB + 1)
                if len(raw) > 200 * MB:
                    raise ValueError('the list is larger than expected')
    head = raw.lstrip()[:1]
    if head in (b'{', b'['):                               # an error message instead of a list
        try:
            msg = json.loads(raw.decode('utf-8', 'replace'))
            msg = msg.get('query_status') or msg.get('message') or msg.get('error') or str(msg) if isinstance(msg, dict) else str(msg)
        except ValueError:
            msg = raw[:200].decode('utf-8', 'replace')
        raise ValueError(str(msg)[:200])
    out = set()
    for line in raw.decode('utf-8', 'replace').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if kind == 'sha256':
            m = re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', line.lower())
            if m:
                out.add(m.group(0))
                if families is not None:            # MalwareBazaar's 9th column is the family ("signature")
                    cols = re.findall(r'"([^"]*)"', line)
                    fam = cols[8].strip() if len(cols) >= 9 else ''
                    if fam.lower() not in ('', 'n/a', 'null', 'none') and _FAMILY_RX.fullmatch(fam):
                        families[m.group(0)] = fam
        else:
            m = re.search(r'"(https?://[^"]+)"', line) or re.search(r'(https?://[^\s,"]+)', line)
            if m and len(m.group(1)) < 2048:
                out.add(m.group(1).strip().lower())
    return out


def threatfox_rows(j):
    """(sha256 -> family, urls, domains -> family, c2 'ip:port' -> family) from a ThreatFox get_iocs answer."""
    if not isinstance(j, dict):
        raise ValueError('ThreatFox sent something unexpected')
    if j.get('query_status') not in ('ok', 'no_result'):
        raise ValueError(str(j.get('query_status') or j.get('message') or 'ThreatFox refused the request')[:200])
    hashes, urls, domains, c2 = {}, set(), {}, {}
    for x in j.get('data') or []:
        if not isinstance(x, dict):
            continue
        ioc, t = str(x.get('ioc') or '').strip(), str(x.get('ioc_type') or '')
        fam = str(x.get('malware_printable') or '').strip()
        fam = fam if fam.lower() not in ('', 'unknown malware', 'n/a') and _FAMILY_RX.fullmatch(fam) else ''
        if t == 'sha256_hash' and re.fullmatch(r'[0-9a-fA-F]{64}', ioc):
            hashes[ioc.lower()] = fam
        elif t == 'url' and re.match(r'https?://', ioc, re.I) and len(ioc) < 2048:
            urls.add(ioc.lower())
        elif t == 'domain' and re.fullmatch(r'[A-Za-z0-9.-]{3,253}', ioc) and '.' in ioc:
            domains[ioc.lower().strip('.')] = fam
        elif t == 'ip:port' and re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}:\d{1,5}', ioc):
            c2[ioc] = fam
    return hashes, urls, domains, c2


def _threatfox(key, days):
    body = json.dumps({'query': 'get_iocs', 'days': max(1, min(7, int(days)))}).encode()
    req = urllib.request.Request(THREATFOX_API, data=body, headers={
        'User-Agent': 'Ellis-scanner', 'Accept': 'application/json', 'Content-Type': 'application/json', 'Auth-Key': key})
    with _open_same_host(req, timeout=90) as resp:
        raw = resp.read(80 * MB + 1)
    if len(raw) > 80 * MB:
        raise ValueError('download larger than expected')
    return threatfox_rows(json.loads(raw.decode('utf-8', 'replace') or 'null'))


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to https, and with same_host only to the same https host. Left to itself urllib sends
    every header of the first request, an API key included, on to wherever a redirect points, even plain http."""
    def __init__(self, same_host):
        super().__init__()
        self.same_host = same_host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new, old = urllib.parse.urlsplit(newurl), urllib.parse.urlsplit(req.full_url)
        try:                                        # another port on the same name is another server
            same = ((new.hostname or '').lower(), new.port or 443) == ((old.hostname or '').lower(), old.port or 443)
        except ValueError:                          # a port that is not a number
            same = False
        if new.scheme != 'https' or (self.same_host and not same):
            return None                             # urllib then reports the redirect as an HTTP error
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _tls_context():
    """Certificate and host-name checks on, from Windows' own certificate store, and no TLS key log. Python's default
    context writes every connection's session keys to the file named in the SSLKEYLOGFILE environment variable when
    that is set (people set it to debug browsers and forget it). With that file and a network capture, the requests
    that carry an API key could be read."""
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)           # verify_mode CERT_REQUIRED and check_hostname by default
    ctx.load_default_certs()
    return ctx


def _opener(same_host):
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=_tls_context()), _SafeRedirect(same_host))


def _windows_fetch_roots(host, port=443):
    """Asks Windows to build the certificate chain of host, which makes Windows fetch a trusted root it does not have
    on this PC yet. Windows keeps only the roots it has needed so far and gets the others from Microsoft on demand;
    Python sees only the ones already here, so a server under a root this PC never met fails with "unable to get
    local issuer certificate" although every browser accepts it. Nothing is trusted because of this call: it only
    lets Windows add what Microsoft's own root programme lists, and the connection is then checked again in full.
    To read the chain, one handshake is made without checking it and closed at once; no request is sent on it."""
    if os.name != 'nt':
        return False
    import ssl, socket, ctypes
    from ctypes import wintypes
    look = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    look.check_hostname, look.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=20) as sock:
        with look.wrap_socket(sock, server_hostname=host) as tls:
            chain = [bytes(c) for c in (tls.get_unverified_chain() or [])] if hasattr(tls, 'get_unverified_chain') \
                else [tls.getpeercert(True)]
    if not chain or not chain[0]:
        return False

    class Usage(ctypes.Structure):
        _fields_ = [('cUsageIdentifier', wintypes.DWORD), ('rgpszUsageIdentifier', ctypes.c_void_p)]

    class Match(ctypes.Structure):
        _fields_ = [('dwType', wintypes.DWORD), ('Usage', Usage)]

    class Para(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.DWORD), ('RequestedUsage', Match)]

    c32 = ctypes.WinDLL('crypt32', use_last_error=True)
    c32.CertOpenStore.restype = ctypes.c_void_p
    c32.CertOpenStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
    c32.CertAddEncodedCertificateToStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD,
                                                     wintypes.DWORD, ctypes.c_void_p]
    c32.CertCreateCertificateContext.restype = ctypes.c_void_p
    c32.CertCreateCertificateContext.argtypes = [wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD]
    c32.CertGetCertificateChain.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    c32.CertFreeCertificateChain.argtypes = [ctypes.c_void_p]
    c32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    c32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    enc = 0x10001                                               # X.509 and PKCS #7
    store = c32.CertOpenStore(ctypes.c_void_p(2), 0, None, 0, None)     # a store in memory, for the intermediates
    leaf = c32.CertCreateCertificateContext(enc, chain[0], len(chain[0]))
    built = ctypes.c_void_p()
    try:
        if not store or not leaf:
            return False
        for der in chain[1:]:
            c32.CertAddEncodedCertificateToStore(store, enc, der, len(der), 4, None)
        para = Para()
        para.cbSize = ctypes.sizeof(Para)
        return bool(c32.CertGetCertificateChain(None, leaf, None, store, ctypes.byref(para), 0, None, ctypes.byref(built)))
    finally:
        if built:
            c32.CertFreeCertificateChain(built)
        if leaf:
            c32.CertFreeCertificateContext(leaf)
        if store:
            c32.CertCloseStore(store, 0)


def _missing_root(err):
    """True when err is a failed certificate check of the kind a root missing from this PC gives."""
    import ssl
    why = getattr(err, 'reason', err)
    return isinstance(why, ssl.SSLCertVerificationError) and getattr(why, 'verify_code', None) in (19, 20, 21)


def _open_checked(same_host):
    """An opener's open(req, timeout=...). When the certificate check fails for want of a root, Windows is asked to
    fetch it and the request is made once more with the store read afresh. The check is never skipped or loosened:
    if it fails again, the first error is raised."""
    box = [_opener(same_host)]

    def open_(req, timeout=60):
        try:
            return box[0].open(req, timeout=timeout)
        except OSError as e:
            if not _missing_root(e):
                raise
            url = urllib.parse.urlsplit(req.full_url if hasattr(req, 'full_url') else str(req))
            try:
                _windows_fetch_roots(url.hostname, url.port or 443)
            except Exception:
                raise e from None
            box[0] = _opener(same_host)                 # reads Windows' store again
            try:
                return box[0].open(req, timeout=timeout)
            except OSError as again:
                raise (e if _missing_root(again) else again) from None
    return open_


_open_https = _open_checked(False)          # https only (nothing that carries a key uses this one)
_open_same_host = _open_checked(True)       # requests carrying a key: same host only


def scrub_secret(text, *secrets):
    """text with every secret (and its URL-quoted form) replaced by "(key hidden)". The abuse.ch list addresses carry
    the key in the address itself, so nothing derived from such a request is shown or stored without this."""
    text = str(text)
    for s in secrets:
        s = (s or '').strip()
        if len(s) >= 6:
            for form in {s, urllib.parse.quote(s, safe='')}:
                text = text.replace(form, '(key hidden)')
    return text


def _fetch(url, limit=120 * MB):
    # the abuse.ch list addresses carry the key, so a redirect is followed only on the same host
    req = urllib.request.Request(url, headers={'User-Agent': 'Ellis-scanner', 'Accept': 'text/csv, */*'})
    with _open_same_host(req, timeout=60) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError('download larger than expected')
    return data


def intel_update(key, force=False):
    """Downloads the recent MalwareBazaar and URLhaus lists and merges them into the local threat list."""
    key = (key or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{16,128}', key):
        return dict(intel_status(), ok=False, error='Add your free abuse.ch Auth-Key in Settings first (the MalwareBazaar key).')
    if not _intel_lock.acquire(blocking=False):
        return dict(intel_status(), ok=False, error='An update is already running.')
    try:
        try:
            d = _intel_read()
        except OSError:
            return dict(intel_status(), ok=False, error='Another program has the threat list open. Try again in a minute.')
        if not force and 0 <= time.time() - float(d['meta'].get('fetched_ts') or 0) < INTEL_MIN_GAP:
            _intel_apply(d)
            return dict(intel_status(), ok=True, skipped=True, added={})
        today = datetime.date.today().isoformat()
        now = datetime.datetime.now().isoformat(timespec='seconds')
        added, errs = {}, []
        fams = {}
        feeds = d['meta'].setdefault('feeds', {})
        if not isinstance(feeds, dict):
            feeds = d['meta']['feeds'] = {}

        def feed(name, error=''):
            f = feeds.get(name)
            if not isinstance(f, dict):
                f = feeds[name] = {}
            if error:
                f['error'] = error
            else:
                f.update(ok=now, error='')
        for kind, url, name in INTEL_FEEDS:
            try:
                rows = _intel_rows(_fetch(url.format(key=urllib.parse.quote(key, safe=''))), kind,
                                   fams if kind == 'sha256' else None)
            except urllib.error.HTTPError as ex:
                errs.append(f'{name}: ' + ('the key was not accepted' if ex.code in (401, 403) else f'server said {ex.code}'))
                feed(name, errs[-1][len(name) + 2:])
                continue
            except Exception as ex:
                errs.append(f'{name}: {scrub_secret(ex, key)[:120] or ex.__class__.__name__}')
                feed(name, errs[-1][len(name) + 2:])
                continue
            feed(name)
            before = len(d[kind])
            for x in rows:
                d[kind].setdefault(x, today)
            added[name] = len(d[kind]) - before
        last = float(d['meta'].get('threatfox_ts') or 0)
        try:
            th, tu, td, tc = _threatfox(key, (time.time() - last) / 86400 + 1 if 0 < last <= time.time() else 7)
        except urllib.error.HTTPError as ex:
            errs.append('ThreatFox: ' + ('the key was not accepted' if ex.code in (401, 403) else f'server said {ex.code}'))
            feed('ThreatFox', errs[-1][11:])
        except Exception as ex:
            errs.append(f'ThreatFox: {scrub_secret(ex, key)[:120] or ex.__class__.__name__}')
            feed('ThreatFox', errs[-1][11:])
        else:
            feed('ThreatFox')
            n = sum(len(d[k]) for k in ('sha256', 'urls', 'domains', 'c2'))
            for kind, rows in (('sha256', th), ('urls', tu), ('domains', td), ('c2', tc)):
                for x in rows:
                    d[kind].setdefault(x, today)
            fams.update({h: f for h, f in th.items() if f})
            for kind, rows in (('domains', td), ('c2', tc)):
                d['family'].update({x: f for x, f in rows.items() if f})
            added['ThreatFox'] = sum(len(d[k]) for k in ('sha256', 'urls', 'domains', 'c2')) - n
            d['meta']['threatfox_ts'] = time.time()
        d['family'].update(fams)
        cutoff = {k: (datetime.date.today() - datetime.timedelta(days=n)).isoformat() for k, n in INTEL_KEEP_DAYS.items()}
        for k in ('sha256', 'urls', 'domains', 'c2'):
            keep = sorted(((v, x) for x, v in d[k].items() if str(v) >= cutoff[k]), reverse=True)[:INTEL_MAX[k]]
            d[k] = {x: v for v, x in keep}
        live = set(d['sha256']) | set(d['domains']) | set(d['c2'])
        d['family'] = {x: f for x, f in d['family'].items() if x in live}
        d['meta'].update(checked=now, error='; '.join(errs))
        if added:
            d['meta'].update(updated=now, fetched_ts=time.time())
        tmp = INTEL_FILE + '.tmp'
        data = json.dumps(d, separators=(',', ':')).encode('utf-8')
        with open(tmp, 'wb') as f:
            f.write(data)
        seal.about_to_write(INTEL_FILE, data)
        os.replace(tmp, INTEL_FILE)
        _intel_apply(d)
        if not added:
            return dict(intel_status(), ok=False, error='; '.join(errs) or 'nothing downloaded')
        return dict(intel_status(), ok=True, skipped=False, added=added, warnings=errs)
    finally:
        _intel_lock.release()


try:
    intel_reload()
except Exception:                                  # a damaged list file must never stop a scan
    pass


# ----------------------------------------------------------------------------- small helpers
def human(n):
    n = float(n or 0)
    for u in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or u == 'TB':
            return f'{n:.0f} {u}' if u == 'B' else f'{n:.1f} {u}'
        n /= 1024


def ext_of(name):
    b = name.replace('\\', '/').rsplit('/', 1)[-1]
    # Windows drops dots and spaces from the end of a name, and "::$DATA" names the file's ordinary contents, so
    # "run.bat." and "run.bat::$DATA" inside an archive are unpacked and run as run.bat
    if b[-7:].lower() == '::$data':
        b = b[:-7]
    b = b.rstrip('. ')
    i = b.rfind('.')
    return b[i + 1:].lower().strip() if i >= 0 else ''


_UW_ROOTS = None


def _uw_roots():
    """Folders an ordinary user can write to: the profile, AppData, ProgramData, Public, Temp, and any personal
    folder (Downloads, Documents...) moved to another drive. Read once."""
    global _UW_ROOTS
    if _UW_ROOTS is None:
        sysd = (os.environ.get('SystemDrive') or 'C:')[:2].lower()
        roots = {sysd + '\\users\\', sysd + '\\programdata\\', sysd + '\\windows\\temp\\'}
        dirs = [os.environ.get(v) for v in ('USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'ProgramData', 'PUBLIC',
                                            'TEMP', 'TMP', 'OneDrive')]
        try:
            if not IS_WINDOWS:
                raise OSError
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders') as k:
                i = 0
                while True:
                    try:
                        v = winreg.EnumValue(k, i)[1]
                    except OSError:
                        break
                    i += 1
                    if isinstance(v, str):
                        dirs.append(os.path.expandvars(v))
        except OSError:
            pass
        for x in dirs:
            if x and len(x) > 3 and x[1:3] == ':\\' and '%' not in x:
                roots.add(os.path.normpath(x).lower().rstrip('\\') + '\\')
        _UW_ROOTS = tuple(roots)
    return _UW_ROOTS


# What Windows calls the personal folders in "User Shell Folders" (Downloads only has a number there).
_SHELL_NAMES = {'Desktop': 'Desktop', 'Documents': 'Personal', 'Pictures': 'My Pictures', 'Music': 'My Music',
                'Videos': 'My Video', 'Downloads': '{374DE290-123F-4565-9164-39C4925E467B}'}


def personal_dirs(*names):
    """The existing personal folders of these names: the usual place in the profile, and where Windows says the folder
    is now, if the user moved it (to D:, for example). Before, a moved folder was silently not watched."""
    out = [os.path.join(HOME, n) for n in names]
    if IS_WINDOWS and os.path.normcase(HOME) == os.path.normcase(os.path.expanduser('~')):
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders') as k:
                for n in names:
                    try:
                        v = os.path.expandvars(str(winreg.QueryValueEx(k, _SHELL_NAMES[n])[0]))
                    except (OSError, KeyError):
                        continue
                    if len(v) > 3 and v[1:3] == ':\\' and '%' not in v:
                        out.append(os.path.normpath(v))
        except OSError:
            pass
    seen, dirs = set(), []
    for d in out:
        k = os.path.normcase(os.path.realpath(d))
        if k not in seen and os.path.isdir(d):
            seen.add(k)
            dirs.append(d)
    return dirs


def each(items, fn):
    """fn(item) for every item. A failure is raised only after the last one, so one odd item cannot hide the others."""
    first = None
    for it in items:
        try:
            fn(it)
        except Exception as e:
            first = first or e
    if first is not None:
        raise first


def user_writable(p):
    pl = (p or '').lower().replace('/', '\\')
    if pl.startswith('\\\\?\\'):
        pl = pl[4:]
    if pl.startswith(_uw_roots()):
        return True
    if len(pl) < 4 or pl[1:3] != ':\\':
        return False
    protected = pl[2:].startswith(('\\program files\\', '\\program files (x86)\\', '\\windows\\'))
    # Other drives (D:\, E:\, USB sticks) have no Windows permissions protecting them unless it is a Program Files
    # or Windows folder, so programs there are treated like ones in the user folder. On the Windows drive a Temp
    # folder (C:\Temp, a program's own temp) counts too, but not one inside Program Files or Windows.
    # The same holds on the Windows drive: by default any user may create a folder in C:\ and owns what they put in
    # it (C:\Games, C:\Intel, C:\x), so only Windows and Program Files count as protected there too.
    return not protected


def entropy(b):
    n = len(b)
    if not n:
        return 0.0
    e = 0.0
    seen = collections.Counter(b)       # one pass over the bytes (three times faster than counting each value)
    for i in sorted(seen):              # in byte order, so the sum is the same number to the last digit
        p = seen[i] / n
        e -= p * math.log2(p)
    return e


def sample(m, off, size, cap=1 * MB):
    """Up to `cap` bytes spread over [off, off+size)."""
    if size <= cap:
        return bytes(m[off:off + size])
    part = cap // 3
    mid = off + size // 2
    return bytes(m[off:off + part]) + bytes(m[mid:mid + part]) + bytes(m[off + size - part:off + size])


def u16_variant(s):
    return b''.join(bytes([c]) + b'\x00' for c in s)


STR_NEAR = 48 * MB              # of a program's text is copied and searched in one piece
STR_FAR = 160 * MB              # and up to here a piece at a time; past it the result says the text was not all checked


def far_hits(m, start, end, needles):
    """Which of the needles (lower-case bytes) occur between start and end, in ASCII or UTF-16. Reads 16 MB at a
    time with an overlap, so a program of any size is searched without being copied whole."""
    found, left, pos = set(), set(needles), start
    while pos < end and left:
        piece = bytes(m[max(start, pos - 512):min(end, pos + 16 * MB)]).lower()
        wide = b'\x00' in piece
        for n in list(left):
            if n in piece or wide and u16_variant(n) in piece:
                found.add(n)
                left.discard(n)
        pos += 16 * MB
    return found


def contains_any(blob, needles):
    """needles are lower-case bytes; blob already lower-cased. Checks ASCII and UTF-16 forms."""
    hits = []
    wide = b'\x00' in blob          # speed only: every UTF-16 form has a zero byte, so text without one has none
    for n in needles:
        if n in blob or wide and u16_variant(n) in blob:
            hits.append(n.decode('latin1'))
    return hits


def new_result(path, size=0):
    return {'path': path, 'name': os.path.basename(path.replace('!', '\\')), 'size': size, 'kind': '?',
            'reasons': [], 'details': {}, 'members': [], 'sha256': '', 'sha1': '', 'md5': '',
            'bomb': False, 'known_malware': False, 'pup': False, 'signed_valid': False, 'signer': '', 'sig_status': '',
            'downloaded': False, 'error': '', 'score': 0, 'level': 'low', 'verdict': '', 'company': '',
            'incomplete': False}


REASONS_MAX = 200


def add(r, pts, text, hard=False):
    rs = r['reasons']
    for p, t, h in rs:
        if t == text:
            return
    new = (int(round(pts)), text, bool(hard))
    if len(rs) >= REASONS_MAX:
        # A file can be made to give thousands. The weightiest are kept, so a pile of small ones cannot push out
        # the one that matters, whichever comes first.
        def weight(x):
            return x[2], abs(x[0])
        i = min(range(len(rs)), key=lambda k: weight(rs[k]))
        if weight(new) > weight(rs[i]):
            rs[i] = new
        return
    rs.append(new)


def incomplete(r, text):
    """A limit stopped Ellis before it had checked everything inside. The result then never reads 'No threats found'
    and is never remembered as clean, so a file cannot hide behind the limits. Every gap is listed, but together they
    add 8 points once: a large harmless archive easily has two or three, and that alone must not make it Medium."""
    r['incomplete'] = True
    add(r, 0 if r.get('gap_scored') else 8, text)
    r['gap_scored'] = True


def bomb(r, text):
    r['bomb'] = True
    add(r, 50, 'ZIP BOMB: ' + text, True)


def new_ctx(budget=1 * GB, seconds=90):
    return {'budget': budget, 'deadline': time.time() + seconds, 'cancel': None}


def ctx_expired(ctx):
    return ctx['budget'] <= 0 or time.time() > ctx['deadline'] or (ctx.get('cancel') and ctx['cancel'].is_set())


def cert_table_extra(m, off, sz):
    """Bytes in a program's certificate table that belong to no signature. Each entry is a length, a type and one
    signature (DER); Windows does not hash this table and by default accepts an entry longer than its signature, so
    anything can ride there under a still-valid signature (CVE-2013-3900). Up to 8 bytes per entry is alignment."""
    extra, pos, end = 0, off, min(off + sz, len(m))
    for _ in range(16):
        if pos + 8 > end:
            break
        ln, _rev, typ = struct.unpack_from('<IHH', m, pos)
        if ln < 8 or pos + ln > end:
            break
        if typ == 2 and ln >= 12 and m[pos + 8] == 0x30:        # WIN_CERT_TYPE_PKCS_SIGNED_DATA: a DER SEQUENCE
            b = m[pos + 9]
            if b < 0x80:
                der = 2 + b
            elif 0x81 <= b <= 0x84 and pos + 10 + (b & 0x7f) <= end:
                der = 2 + (b & 0x7f) + int.from_bytes(m[pos + 10:pos + 10 + (b & 0x7f)], 'big')
            else:
                der = 0                                          # indefinite length: cannot be measured here
            if der and ln - 8 - der > 8:
                extra += ln - 8 - der
        pos += (ln + 7) & ~7
    if end - pos > 8:
        extra += end - pos
    return extra


def level_of(score):
    return 'critical' if score >= 75 else 'high' if score >= 45 else 'medium' if score >= 20 else 'low'


def finalize(r):
    if r.get('text_cut') and not (r['signed_valid'] and r.get('sig_discount', True)):
        # A very large program whose text was not all searched. With a signature Windows trusts that is a detail;
        # without one, the unread part is somewhere to hide, and the result says so.
        r['text_cut'] = False
        incomplete(r, f"only the first {human(STR_FAR)} of this program's text was checked")
    hard = sum(p for p, t, h in r['reasons'] if h)
    heur = sum(p for p, t, h in r['reasons'] if not h and p > 0)
    neg = sum(p for p, t, h in r['reasons'] if p < 0)
    # signed: heuristics count less, most for the big known publishers - but only when the certificate could be
    # checked against a revocation list (apply_signature clears 'sig_discount' when it could not)
    if r['signed_valid'] and r.get('sig_discount', True):
        heur *= 0.4 if r.get('trusted_signer') else 0.6
    # What an Electron app's own code does is in other files. A signature or a known fingerprint speaks for this file
    # only, so it takes nothing off those points.
    app = r.get('app_code') or 0
    s = int(min(100, round(max(0, hard - app + heur + neg)) + app))
    lvl = level_of(s)
    if r['bomb'] and LEVELS.index(lvl) < 2:
        lvl, s = 'high', max(s, 45)
    if r['known_malware']:
        lvl, s = 'critical', max(s, 90)
    r['score'], r['level'] = s, lvl
    if r['known_malware']:
        v = 'Reported as malware'       # by the list, scanner or marker that the reasons name: Ellis itself only passes it on
    elif r['bomb']:
        v = 'Zip bomb - do not extract'
    elif lvl == 'critical':
        v = 'Very high risk'
    elif lvl == 'high':
        v = 'High risk'
    elif lvl == 'medium':
        v = 'Suspicious'
    elif r['kind'] == 'cloud':
        v = 'Not checked: only online'
    elif r['error'] or r.get('incomplete'):
        v = 'Could not fully scan'
    elif r['signed_valid'] and r.get('trusted_signer'):
        v = 'Trusted (signed)'
    elif s:
        v = 'Low risk'                  # something was noted, though too little to call the file suspicious
    else:
        v = 'No threats found'
    r['verdict'] = v
    return r


ZIP_EXT = set('zip jar docx docm dotx dotm xlsx xlsm xlsb xltx xltm pptx pptm ppsx potx potm apk war ear'.split())


def zip_end_record(data, strict=False):
    """True if the last 64 KB hold a zip end record. strict: the record must also end exactly at the end of the
    file and point inside it, so four chance bytes in some other file are not taken for one."""
    try:
        n = len(data)
        tail = bytes(data[max(0, n - 65557):])
    except Exception:
        return False
    i = tail.rfind(b'PK\x05\x06')
    if i < 0 or len(tail) - i < 22:
        return False
    if not strict:
        return True
    size, start, clen = struct.unpack_from('<IIH', tail, i + 12)
    return i + 22 + clen == len(tail) and 0 < size and size + start <= n


def sniff(data, name=''):
    h = bytes(data[:600])
    ext = ext_of(name)
    if h[:2] == b'MZ':
        return 'pe'
    if h[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
        return 'zip'
    if h[:2] == b'\x1f\x8b':
        return 'gz'
    if h[:3] == b'BZh':
        return 'bz2'
    if h[:6] == b'\xfd7zXZ\x00':
        return 'xz'
    if h[:6] == b'7z\xbc\xaf\x27\x1c':
        return '7z'
    if h[:6] in (b'Rar!\x1a\x07',):
        return 'rar'
    if h[:4] == b'MSCF':
        return 'cab'
    if h[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        return 'ole'
    if h[:4] == b'L\x00\x00\x00' and h[4:8] == b'\x01\x14\x02\x00':
        return 'lnk'
    if h[:4] == b'ITSF':
        return 'chm'
    if h[:16] == b'\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3':
        return 'onenote'
    if h[:8] in (b'conectix', b'vhdxfile'):
        return 'disk'
    if tar_header(h):
        return 'tar'
    if h[:4] == b'\x04\0\0\0' and h[16:17] == b'{' and (ext == 'asar' or h[17:].lstrip()[:7] == b'"files"'):
        return 'asar'
    try:
        if len(data) > 0x8006 and bytes(data[0x8001:0x8006]) in (b'CD001', b'BEA01'):
            return 'iso'
        if diskimage.vhd_footer(data):          # a fixed-size .vhd is the bare disk with its mark at the very end
            return 'disk'
        if ext in RAW_DISK_EXT and diskimage.raw_start(data):
            return 'rawdisk'
    except Exception:
        pass
    if h[:4] == b'\xca\xfe\xba\xbe':
        return 'class'
    # Everything above is a magic number at a fixed place. Only now the looser tests: a PDF may start a little way
    # in, and a zip may have other bytes in front (unzip tools and Java find it from its end record). Tested earlier,
    # "%PDF-" inside a shortcut's arguments or a tar member's name made the whole file a PDF.
    if h[:5] == b'%PDF-':
        return 'pdf'
    if zip_end_record(data, strict=ext not in ZIP_EXT):
        return 'zip'
    if b'%PDF-' in h[:1024]:
        return 'pdf'
    if rtf_start(h):
        return 'rtf'
    if ext in WEB:
        return 'web'
    if ext in SCRIPT or ext in SHORTCUT:
        return 'script' if ext not in ('url', 'website') else 'urlfile'
    if ext == 'eml' or mail_start(data):
        return 'eml'
    return 'other'


def tar_header(h):
    """True if these 512 bytes are the header of a tar entry. Newer tar files carry the word "ustar"; the old format
    (still written by some tools, and opened by Windows and every unpacker) has no mark at all, only a checksum of
    the header, so that is what is tested."""
    h = bytes(h[:512])
    if len(h) < 512:
        return False
    if h[257:262] == b'ustar':
        return True
    field = h[148:156].strip(b' \x00')
    if h[0] < 0x20 or not re.fullmatch(rb'[0-7]{1,8}', field) or not re.fullmatch(rb'[0-7 \x00]{12}|[\x80\xff].{11}', h[124:136], re.S):
        return False
    rest = h[:148] + h[156:]
    return int(field, 8) in (sum(rest) + 256, sum(rest) + 256 - 256 * sum(1 for c in rest if c > 127))


def rtf_start(h):
    """Word treats a file as RTF by these first characters, whatever the file is called (.doc included)."""
    return bytes(h[:64]).lstrip(b' \t\r\n')[:4] == b'{\\rt'


_MAIL_HEAD = re.compile(rb'(?:received|return-path|delivered-to|from|to|subject|date|message-id|mime-version|'
                        rb'content-type|x-[a-z0-9-]{1,40}):[ \t]', re.I)


def mail_start(data):
    """An e-mail saved under another name: it starts with a mail header line and has the lines every message with
    attachments has."""
    if not _MAIL_HEAD.match(bytes(data[:64])):
        return False
    low = bytes(data[:16 * KB]).lower()
    return b'\nmime-version:' in b'\n' + low and b'\ncontent-type:' in b'\n' + low


def hash_all(r, m):
    """SHA-256, SHA-1 and MD5 of the whole file. Big files hash on three threads at once (hashlib releases the GIL),
    so a 1.4 GB installer costs one pass of the slowest hash instead of all three in a row."""
    hs = [hashlib.sha256(), hashlib.sha1(), hashlib.md5()]

    def run(h):
        mv = memoryview(m)
        try:
            for i in range(0, len(m), 4 * MB):
                h.update(mv[i:i + 4 * MB])
        finally:
            mv.release()
    if len(m) > 16 * MB:
        ts = [threading.Thread(target=run, args=(h,), daemon=True) for h in hs[1:]]
        for t in ts:
            t.start()
        run(hs[0])
        for t in ts:
            t.join()
    else:
        for h in hs:
            run(h)
    r['sha256'], r['sha1'], r['md5'] = (h.hexdigest() for h in hs)


# ----------------------------------------------------------------------------- per-file cache (hashes, signatures)
# Keyed by path + size + modified time, so any change to a file throws its entry away. Only facts about the bytes are
# kept (hashes, Authenticode result); every risk rule still runs on every scan, so new rules and threat lists apply.
CACHE_FILE = os.path.join(APP_DIR, 'scan-cache.json')
CACHE_MAX = 30000                           # about 8 MB at most
SIG_CACHE_DAYS = 7                          # signatures are re-checked weekly, so a newly revoked certificate shows up
_fc = {'data': None, 'dirty': 0}
_fc_lock = threading.Lock()


def _fcache():
    if _fc['data'] is None:
        d = None
        state = seal.check(CACHE_FILE)
        try:
            if state != seal.CHANGED:           # a cache changed outside Ellis is not believed: files are checked again
                with open(CACHE_FILE, encoding='utf-8') as f:
                    d = json.load(f)
        except (OSError, ValueError):
            pass
        if state == seal.CHANGED:
            seal.note(CACHE_FILE, 'cache')
            _fc['dirty'] = 1
        elif state == seal.UNSEALED:
            seal.seal_now(CACHE_FILE)
        _fc['data'] = d['f'] if isinstance(d, dict) and d.get('v') == 1 and isinstance(d.get('f'), dict) else {}
    return _fc['data']


_share_api = []


def _open_sharing_all(path, flags):
    """An opener for open(): the same file descriptor Python would make, but with delete sharing as well."""
    import ctypes
    import msvcrt
    from ctypes import wintypes
    if not _share_api:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        _share_api.append(k32)
    k32 = _share_api[0]
    # GENERIC_READ, share read | write | delete, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL
    h = k32.CreateFileW(os.fspath(path), 0x80000000, 0x7, None, 3, 0x80, None)
    if not h or h == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    except Exception:
        k32.CloseHandle(h)
        raise


def open_shared(path):
    """open(path, 'rb') for a file being scanned, without getting in anyone's way. Python's open() on Windows lets
    other programs read and write the file but not rename, move or delete it, so a browser finishing a download or
    an installer replacing a file could fail with "file in use" while Ellis looked at it. This shares deleting too;
    Ellis keeps reading the same file to the end either way. (ransom.read_head does the same for the watch.)"""
    if os.name != 'nt':
        return open(path, 'rb')
    return open(path, 'rb', opener=_open_sharing_all)


_usn_api = []


def file_usn(path):
    """The file's NTFS change number (USN): Windows raises it whenever the file's data, times or attributes change,
    and a program cannot set it back. 0 when it cannot be read (FAT/exFAT drives, some network shares)."""
    try:
        import ctypes
        from ctypes import wintypes
        if not _usn_api:
            k32 = ctypes.WinDLL('kernel32', use_last_error=True)
            k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            k32.CreateFileW.restype = wintypes.HANDLE
            k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                            ctypes.c_void_p]
            k32.DeviceIoControl.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            _usn_api.append(k32)
        k32 = _usn_api[0]
        p = os.path.abspath(path)
        if not p.startswith('\\\\'):
            p = '\\\\?\\' + p
        # FILE_READ_ATTRIBUTES only, share everything, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS: reads nothing
        h = k32.CreateFileW(p, 0x80, 0x7, None, 3, 0x02000000, None)
        if not h or h == wintypes.HANDLE(-1).value:
            return 0
        try:
            buf = ctypes.create_string_buffer(1024)
            n = wintypes.DWORD(0)
            if not k32.DeviceIoControl(h, 0x000900EB, None, 0, buf, 1024, ctypes.byref(n), None) or n.value < 32:
                return 0                                        # FSCTL_READ_FILE_USN_DATA
            major = struct.unpack_from('<H', buf.raw, 4)[0]
            off = 24 if major == 2 else 40 if major == 3 else 0     # USN_RECORD_V2 / V3
            return struct.unpack_from('<q', buf.raw, off)[0] if off and n.value >= off + 8 else 0
        finally:
            k32.CloseHandle(h)
    except Exception:
        return 0


def _stat_key(st):
    return [st.st_size, st.st_mtime_ns, getattr(st, 'st_ino', 0), getattr(st, 'st_birthtime_ns', 0)]


def _cache_key(st, path):
    """What must be unchanged for a cached fact about a file to be reused: size, modified time, the file's own
    identity on the disk, its creation time, and its NTFS change number. A different file moved into the same path
    with the same size and a copied modified time no longer passes for the one checked earlier, and neither does the
    same file rewritten in place with its size kept and its modified time put back: Windows raises the change number
    on every write and a program cannot lower it. On drives without one (FAT, exFAT) the number is 0 and only the
    first four count. Entries written by earlier versions have a shorter key and are simply checked again once."""
    return _stat_key(st) + [file_usn(path)]


def cache_get(path, st, part):
    with _fc_lock:
        e = _fcache().get(path.lower())
        k = e.get('k') if e else None
        if not isinstance(k, list) or len(k) != 5 or k[:4] != _stat_key(st):
            return None                                     # cheap parts first: no file is opened for a miss
        v = e.get(part)
    if v is None:
        return None
    usn = file_usn(path)
    # On Windows drives without a change number (FAT, exFAT, some shares) nothing shows that a file was rewritten
    # with its size kept and its times put back, so nothing is reused there: the file is checked again.
    return v if k[4] == usn and (usn or not IS_WINDOWS) else None


def cache_put(path, st, part, value, key=None):
    """`key` is the file's _cache_key taken BEFORE the fact was worked out. Callers that read the file pass it, so a
    file that changed while it was being read is stored under the old key and never matches again."""
    k = key or _cache_key(st, path)
    key = path.lower()
    with _fc_lock:
        f = _fcache()
        e = f.pop(key, None)
        if not e or e.get('k') != k:
            e = {'k': k}
        e[part] = value
        f[key] = e                          # re-inserted last: the oldest entries are dropped first when trimming
        _fc['dirty'] += 1


_save_lock = threading.Lock()


def cache_save():
    with _save_lock:                        # the file and its seal belong together: one writer at a time
        _cache_save()


def _cache_save():
    with _fc_lock:
        if not _fc['dirty'] or _fc['data'] is None:
            return
        f = _fc['data']
        for key in list(f)[:max(0, len(f) - CACHE_MAX)]:
            del f[key]
        snap = json.dumps({'v': 1, 'f': f}, separators=(',', ':'))
        _fc['dirty'] = 0
    tmp = CACHE_FILE + '.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as fh:
            fh.write(snap)
        seal.about_to_write(CACHE_FILE, snap)
        os.replace(tmp, CACHE_FILE)
    except OSError:
        pass


# ----------------------------------------------------------------------------- reusing clean results of unchanged files
# Like the "fingerprinting" big antivirus products do: a file that was clean last time, and has not changed since
# (same path, size and modified time), is not read again while nothing that could change its result has changed:
# the rules (RULES_REV), the threat lists, the scan settings, and at most for a week (so every file gets a full
# re-check weekly, including its signature).
RULES_REV = '2026-12-23.1'          # bump whenever detection rules change


def verdict_gen(settings):
    # the list as it is loaded (and so used), not the file's time: the file may have been edited since
    ioc = hashlib.sha1(repr(sorted((k, sorted(v)) for k, v in IOCS.items())).encode('utf-8', 'replace')).hexdigest()
    try:
        import aegis
        model = aegis.active_sha256()
    except Exception:
        model = ''
    try:
        import yararules
        own_rules = yararules.user_rules_stamp()
    except Exception:
        own_rules = ''
    y, w, _ = datetime.date.today().isocalendar()
    parts = (RULES_REV, _intel['meta'].get('updated') or '', ioc, model, own_rules, y, w,
             bool(settings.get('online')), bool(settings.get('defender', True)), bool(settings.get('aegis', True)))
    return hashlib.sha1(repr(parts).encode()).hexdigest()[:12]


def clean_result_cached(path, gen):
    """(result or None, stat). The result is the earlier clean verdict when it may be reused."""
    try:
        st = os.stat(path)
    except OSError:
        return None, None
    v = cache_get(path, st, 'v')
    if not isinstance(v, dict) or v.get('g') != gen or 'w' in v and app_code_keys(path) != v['w']:
        return None, st
    r = new_result(path, st.st_size)
    for k in ('kind', 'score', 'level', 'verdict', 'sha256', 'sha1', 'md5', 'signed_valid', 'signer', 'sig_status',
              'downloaded', 'company'):
        if k in v:
            r[k] = v[k]
    r['reasons'] = [tuple(x) for x in v.get('reasons') or [] if isinstance(x, list) and len(x) == 3]
    r['details'] = dict(v.get('details') or {})
    r['details']['Last full check'] = f'{v.get("t", "earlier")} (unchanged since, so that result was reused)'
    r['_cached'] = True
    return r, st


def remember_clean(r, st, gen, key=None):
    if st is None or r.get('allowed') or r['error'] or r.get('incomplete') or r.get('not_asked') or r['level'] != 'low' or r['score'] >= 20 or r['known_malware'] \
            or r['bomb'] or r['kind'] in ('cloud', '?') or r.get('app_keys', 0) is None:
        return
    v = {k: r[k] for k in ('kind', 'score', 'level', 'verdict', 'sha256', 'sha1', 'md5', 'signed_valid', 'signer',
                           'sig_status', 'downloaded', 'company') if r.get(k) not in (None, '', False, 0) or k in ('score', 'level')}
    v['reasons'] = [list(x) for x in sorted(r['reasons'], key=lambda x: -abs(x[0]))[:4]]
    v['details'] = {k: d for k, d in list(r['details'].items())[:4] if isinstance(d, str) and len(d) < 200}
    v['g'], v['t'] = gen, datetime.date.today().isoformat()
    if 'app_keys' in r:
        v['w'] = r['app_keys']                  # an Electron app's own code: it can change while the program does not
    cache_put(r['path'], st, 'v', v, key)


def get_text(data, cap=4 * MB):
    b = bytes(data[:cap])
    t = None
    if b[:4] in (b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff') and len(b) % 4 == 0:
        try:                                    # UTF-32 with its mark (it starts like the UTF-16 one)
            t = b.decode('utf-32')
        except UnicodeDecodeError:
            pass
    if t is not None:
        pass
    elif b[:2] in (b'\xff\xfe', b'\xfe\xff'):
        t = b.decode('utf-16', 'replace')
    elif b[:3] == b'\xef\xbb\xbf':
        t = b[3:].decode('utf-8', 'replace')
    else:
        # Without a mark, the first 4 KB decide: every second byte zero is UTF-16, three of four is UTF-32. Counting
        # zero bytes over the whole file let a script hide by adding a run of them at its end, which made all of it
        # read as two-byte gibberish while cmd.exe ran it as written.
        head = b[:4096]
        n = max(len(head) // 2, 1)
        odd, even = head[1::2].count(0) / n, head[0::2].count(0) / n
        if odd > 0.9 and even > 0.4 and len(b) % 4 == 0:
            t = b.decode('utf-32-le', 'replace')
        elif even > 0.9 and odd > 0.4 and len(b) % 4 == 0:
            t = b.decode('utf-32-be', 'replace')
        elif odd > 0.6 and even < 0.2:
            t = b.decode('utf-16-le', 'replace')
        elif even > 0.6 and odd < 0.2:
            t = b.decode('utf-16-be', 'replace')
        else:
            t = b.decode('utf-8', 'replace')
    # a zero character is nothing to the programs that run scripts, so one inside a word must not split it here
    return t.replace('\x00', '').lower() if '\x00' in t else t.lower()


# ----------------------------------------------------------------------------- name / location / download checks
def name_checks(r, name, prefix=''):
    base = name.replace('\\', '/').rsplit('/', 1)[-1]
    if '\u202e' in base or '\u202d' in base:
        add(r, 40, prefix + 'name hides its real extension with an invisible right-to-left character', True)
    if re.search(r'\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|mp[34]|mov|avi|zip|rar|html?)[\s_.\-]*\.'
                 r'(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi|ps1|cpl)$', base, re.I):
        add(r, 35, prefix + f'double extension "{base}": looks like a document or picture but is a program')
    if re.search(r'\s{6}\S', base[-1024:]):      # same matches as \s{6,}\S, without the quadratic search on a huge name
        add(r, 15, prefix + 'long run of spaces in the name, used to push the real extension out of view')


def location_checks(r, path):
    path = plain(path)
    name = r['name'].lower().rstrip(' .')
    pl = path.lower()
    kind = r['kind']
    prog = kind in ('pe', 'script', 'lnk', 'urlfile') or ext_of(path) in DANGEROUS
    if '\\start menu\\programs\\startup\\' in pl and kind != 'other':
        add(r, 15, 'is in a Startup folder, so it runs every time you sign in')
    if not prog or not user_writable(pl):
        return
    for seg in path.split('\\')[3:-1]:
        if re.fullmatch(r'[A-Z]{12,}', seg) or re.fullmatch(r'\d{9,}', seg) or \
                (re.fullmatch(r'[A-Za-z0-9]{20,}', seg) and not re.search(r'[aeiouAEIOU]{1}[a-z]{2}', seg)):
            add(r, 12, f'sits in a randomly named folder ("{seg}"), a common malware hiding place')
            break
    if kind == 'pe':
        if '\\appdata\\local\\temp\\' in pl or pl.startswith('c:\\windows\\temp'):
            add(r, 6, 'program in a Temp folder')
        if re.match(r'^c:\\programdata\\[^\\]+$', pl) or re.match(r'^c:\\users\\[^\\]+\\appdata\\(roaming|local)\\[^\\]+$', pl):
            add(r, 12, 'program placed loose in the top of ProgramData/AppData (unusual for real apps)')
        if name in BROWSER_SIGNERS:
            add(r, 45, BROWSER_IMPOSTER + f' ({r["name"]}) but is not signed by its maker', True)
        elif name in SYSTEM_PROC_NAMES:
            add(r, 45, SYSTEM_IMPOSTER + f' ({r["name"]}) but lives outside Windows', True)
        base = os.path.splitext(name)[0]
        if ext_of(path) == 'dll' and base in SIDELOAD_NAMES:
            folder = os.path.dirname(path)
            try:
                if any(e.lower().endswith('.exe') for e in os.listdir(folder)):
                    add(r, 18, f'"{r["name"]}" has the name of a Windows library and lies next to a program - '
                               f'this can be a trick (DLL side-loading) to make a trusted app load malware')
            except OSError:
                pass


def whose_list(kind, value):
    """Who says so: the list that comes with Ellis, or an entry the user added to iocs.json. A reason must name its
    source, so nobody reads the maker's entry as the user's, or the other way round."""
    return "Ellis's built-in list" if value in DEFAULT_IOCS[kind] else 'the list you added to Ellis'


def ioc_checks(r, path):
    pl = path.lower()
    for h in ('sha256', 'sha1', 'md5'):
        if r[h] and r[h] in IOCS[h]:
            r['known_malware'] = True
            add(r, 95, f'is the same file as a malware sample on {whose_list(h, r[h])}', True)
    if r['sha256'] and r['sha256'] in INTEL_HASHES:
        r['known_malware'] = True
        fam = INTEL_FAMILY.get(r['sha256'])
        add(r, 95, 'is on the abuse.ch list of malware samples' + (f' ({fam})' if fam else ''), True)
    if user_writable(pl):
        low = r['name'].lower()
        if low in DEFAULT_IOCS['names']:    # a name proves nothing about a file: another product may have the same one
            add(r, 20, f'has a file name that malware has also used ({r["name"]})')
        elif low in IOCS['names']:
            add(r, 45, f'has a file name on the list you added to Ellis ({r["name"]})', True)
        for f in IOCS['folders']:
            if f'\\{f}\\' in pl:
                add(r, 45, f'is inside a folder with a name that is on {whose_list("folders", f)} of folders used by malware ("{f}")', True)


def listed_hash(r, data):
    """For a file read out of an archive: is its fingerprint on the user's threat list or the abuse.ch list? A listed
    sample is the same sample when it is zipped."""
    if not (INTEL_HASHES or IOCS['sha256'] or IOCS['sha1'] or IOCS['md5']):
        return
    sha = hashlib.sha256(data).hexdigest()
    for h, digest in (('sha256', sha), ('sha1', IOCS['sha1'] and hashlib.sha1(data).hexdigest()),
                      ('md5', IOCS['md5'] and hashlib.md5(data).hexdigest())):
        if digest and digest in IOCS[h]:
            r['known_malware'] = True
            add(r, 95, f'is the same file as a malware sample on {whose_list(h, digest)}', True)
            break
    if sha in INTEL_HASHES:
        r['known_malware'] = True
        fam = INTEL_FAMILY.get(sha)
        add(r, 95, 'is on the abuse.ch list of malware samples' + (f' ({fam})' if fam else ''), True)


def zone_info(path):
    try:
        with open(path + ':Zone.Identifier', encoding='utf-8', errors='replace') as f:
            txt = f.read(4096)
    except OSError:
        return None
    return dict(re.findall(r'^(\w+)=(.*?)\s*$', txt, re.M))


def _parents(hn):
    """The parent domains of a host name: a.b.example.com -> b.example.com, example.com."""
    parts = hn.split('.')
    return ['.'.join(parts[i:]) for i in range(1, len(parts) - 1)]


def c2_family(ip, port):
    """None, or the family name ('' if unnamed) when ThreatFox lists ip:port as a malware control server."""
    k = f'{ip}:{port}'
    return INTEL_FAMILY.get(k, '') if k in INTEL_C2 else None


def judge_url(r, url, what='downloaded from', exec_like=True):
    try:
        hn = (urllib.parse.urlsplit(url).hostname or '').lower()
    except ValueError:
        return
    if not hn:
        return
    tld = hn.rsplit('.', 1)[-1]
    if url.strip().lower() in INTEL_URLS:
        r['known_malware'] = True
        add(r, 85, f'{what} a link URLhaus lists as spreading malware', True)
    elif hn in INTEL_HOSTS:
        add(r, 40, f'{what} a site that has recently served malware ({hn}, URLhaus)', True)
    elif hn in INTEL_DOMAINS or any(hn.endswith('.' + d) for d in _parents(hn) if d in INTEL_DOMAINS):
        dom = hn if hn in INTEL_DOMAINS else next(d for d in _parents(hn) if d in INTEL_DOMAINS)
        fam = INTEL_FAMILY.get(dom)
        add(r, 60, f'{what} a site ThreatFox lists as used by malware ({dom}' + (f', {fam})' if fam else ')'), True)
    dom = next((d for d in IOCS['domains'] if hn == d or hn.endswith('.' + d)), None)
    if dom:
        r['known_malware'] = True
        add(r, 70, f'{what} a site on {whose_list("domains", dom)} of malware sites ({hn})', True)
    if re.fullmatch(r'[\d.]+', hn) or ':' in hn:
        add(r, 15, f'{what} a bare IP address ({hn}) instead of a named website')
    elif tld in BAD_TLDS and exec_like:
        add(r, 15, f'{what} a ".{tld}" site - an ending that often appears on threat lists')
        flat = hn.replace('-', '').replace('.', '')
        for b in BRANDS:
            if b.replace('-', '') in flat:
                add(r, 25, f'{what} "{hn}", an address that uses the name "{b}" on a ".{tld}" site', True)
                break
    if exec_like and any(a in hn for a in ABUSED_HOSTS):
        add(r, 8, f'{what} a file-sharing site where anyone can upload programs ({hn})')


_streams_api = None
STREAM_QUIET = {'zone.identifier', 'smartscreen'}       # written by Windows and browsers on a downloaded file


STREAMS_MAX = 5000              # more than NTFS can keep in one file's list


def alt_streams(path):
    """The file's alternate data streams as [(name, size)], without its main content. NTFS can keep any number of
    extra streams under one file name. Explorer and `dir` do not show them, the file's size does not count them, and
    a program or script kept in one can be run from there. [] when there are none, off Windows, or on a drive
    without streams."""
    global _streams_api
    if not IS_WINDOWS:
        return []
    try:
        import ctypes
        from ctypes import wintypes
        if _streams_api is None:
            class Found(ctypes.Structure):
                _fields_ = [('size', ctypes.c_longlong), ('name', ctypes.c_wchar * 296)]
            k32 = ctypes.WinDLL('kernel32', use_last_error=True)
            k32.FindFirstStreamW.restype = wintypes.HANDLE
            k32.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
            k32.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            k32.FindClose.argtypes = [wintypes.HANDLE]
            _streams_api = (k32, Found)
        k32, Found = _streams_api
        d, out = Found(), []
        h = k32.FindFirstStreamW(path, 0, ctypes.byref(d), 0)
        if h is None or h == wintypes.HANDLE(-1).value:
            return out
        try:
            while len(out) < STREAMS_MAX:
                if d.name != '::$DATA' and d.name.startswith(':'):
                    out.append((d.name[1:].rsplit(':', 1)[0], d.size))
                if not k32.FindNextStreamW(h, ctypes.byref(d)):
                    break
        finally:
            k32.FindClose(h)
        return out
    except Exception:
        return []


def stream_hides_program(path):
    """True when one of the file's alternate data streams starts like a program or a shortcut (Full scan uses this to
    pick up a harmless-looking file that carries one)."""
    return any(size >= 64 and name.lower() not in STREAM_QUIET and starts_like_program(f'{path}:{name}')
               for name, size in alt_streams(path))


def stream_checks(r, path, ctx):
    """Looks inside the file's alternate data streams. A program, shortcut or script kept in one is checked like a
    file of its own and reported with the file that carries it. Other streams (the "downloaded from" mark, notes
    left by sync tools) are left alone unless their text does what a harmful script does."""
    members = []
    todo = [(n, s) for n, s in alt_streams(path) if n.lower() not in STREAM_QUIET and s >= 16]
    if len(todo) > 64:
        todo.sort(key=lambda t: not starts_like_program(f'{path}:{t[0]}'))      # any number of notes hides no program
        incomplete(r, f'{len(todo) - 64:,} alternate data streams of this file were not checked (limit of 64)')
    for k, (name, size) in enumerate(todo[:64]):
        if ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k:,} alternate data streams of this file were not checked (time/size limit)')
            break
        try:
            with open(f'{path}:{name}', 'rb') as f:
                data = f.read(min(size, 64 * MB))
        except OSError:
            incomplete(r, f'could not read the alternate data stream "{name[:60]}" of this file')
            continue
        ctx['budget'] -= len(data)
        kind = sniff(data, name)
        named = kind in ('pe', 'lnk', 'script', 'urlfile') or ext_of(name) in DANGEROUS
        text = kind == 'other' and size <= MB and b'\x00\x00\x00' not in data[:4096]
        if not (named or text or kind in ('zip', '7z', 'rar', 'cab', 'ole', 'iso', 'disk', 'chm', 'class', 'onenote')):
            continue
        sub = new_result(f'{path}!:{name}', size)
        if len(data) >= size:
            listed_hash(sub, data)
        analyze_blob(sub, name, data, ctx, 1, size=size, kind='script' if text else kind)
        finalize(sub)
        if named:
            what = {'pe': 'program', 'lnk': 'shortcut'}.get(kind, 'script')
            add(r, 30, f'a {what} is hidden in an alternate data stream of this file ("{name[:60]}")')
            members.append(sub)
        elif sub['score'] >= 20:
            add(r, 15, f'an alternate data stream of this file ("{name[:60]}") holds something suspicious')
            members.append(sub)
    if members:
        merge_members(r, members)


def motw_checks(r, path):
    z = zone_info(path)
    if not z:
        return
    zid = z.get('ZoneId', '')
    host, ref = z.get('HostUrl', ''), z.get('ReferrerUrl', '')
    if zid in ('3', '4'):
        r['downloaded'] = True
        r['details']['downloaded from'] = host or '(source not recorded)'
        if ref:
            r['details']['download page'] = ref
        exec_like = r['kind'] in ('pe', 'script', 'lnk', 'urlfile', 'zip', '7z', 'rar', 'iso', 'disk', 'rawdisk', 'ole', 'cab',
                                  'onenote', 'chm', 'web') or ext_of(path) in DANGEROUS
        for u, w in ((host, 'downloaded from'), (ref, 'download started on')):
            if u and not u.startswith(('about:', 'blob:about')):
                judge_url(r, u, w, exec_like)
        if r['kind'] in ('iso', 'disk', 'rawdisk') or ext_of(path) in ('iso', 'img', 'vhd', 'vhdx'):
            add(r, 15, 'disk image from the internet - often used to dodge Windows "downloaded file" warnings')


# ----------------------------------------------------------------------------- programs (PE)
PACKERS = {b'UPX0': 'UPX', b'UPX1': 'UPX', b'.vmp0': 'VMProtect', b'.vmp1': 'VMProtect', b'.vmp2': 'VMProtect',
           b'.themida': 'Themida', b'.winlice': 'WinLicense', b'.aspack': 'ASPack', b'.adata': 'ASPack',
           b'.MPRESS1': 'MPRESS', b'.MPRESS2': 'MPRESS', b'.enigma1': 'Enigma', b'.enigma2': 'Enigma',
           b'.petite': 'Petite', b'.nsp0': 'NsPack', b'.nsp1': 'NsPack', b'.perplex': 'Perplex',
           b'pebundle': 'PEBundle', b'.boom': 'Boom', b'.spack': 'SPack', b'.yP': 'Y0da', b'.ccg': 'CCG',
           b'.packed': 'unknown packer', b'.RLPack': 'RLPack', b'.Upack': 'Upack', b'.taz': 'PESpin'}

API_RULES = [
    (20, 'can write code into other running programs (process injection)',
     {'virtualallocex', 'writeprocessmemory', 'createremotethread', 'ntwritevirtualmemory', 'queueuserapc',
      'setthreadcontext', 'ntunmapviewofsection', 'zwunmapviewofsection', 'rtlcreateuserthread',
      'ntcreatethreadex', 'ntqueueapcthread', 'nwritevirtualmemory'}, 2),
    (10, 'can record keystrokes', {'setwindowshookex', 'getasynckeystate',
                                   'getkeyboardstate', 'registerrawinputdevices', 'getrawinputdata'}, 2),
    (12, 'can decrypt passwords Windows has saved (DPAPI)', {'cryptunprotectdata'}, 1),
    (6, 'checks whether it is being watched by analysis tools', {'isdebuggerpresent', 'checkremotedebuggerpresent',
                                                                 'ntqueryinformationprocess', 'outputdebugstring'}, 3),
    (10, 'downloads files from the internet', {'urldownloadtofile', 'internetopenurl', 'internetreadfile'}, 1),
    (8, 'can take screenshots and read the clipboard', {'bitblt', 'getclipboarddata', 'createcompatiblebitmap',
                                                       'getdesktopwindow'}, 4),
    (8, 'can change its own privileges (debug / token tricks)', {'adjusttokenprivileges', 'lookupprivilegevalue',
                                                                 'openprocesstoken', 'duplicatetokenex',
                                                                 'impersonateloggedonuser'}, 4),
    (10, 'can encrypt files using Windows crypto in bulk (ransomware-style)', {'cryptencrypt', 'bcryptencrypt',
                                                                             'findfirstfile', 'findnextfile',
                                                                             'movefileex'}, 5),
]

# Potentially unwanted programs: described by what they do, never by who makes them (see DETECTIONS.md). Each rule:
# points, reason, needles, how many must be present, and optionally a second list of which one must also be present.
# The points are small: "unwanted" is a label for the user to judge, and such a file is never quarantined by itself.
BROWSER_PROFILES = [b'chrome\\user data', b'edge\\user data', b'firefox\\profiles', b'brave-browser\\user data',
                    b'opera stable', b'chrome/user data', b'mozilla/firefox']
PUP_RULES = [
    (8, 'offers to install other software during setup (bundled offers)',
     [b'special offer', b'recommended software', b'sponsored offer', b'accept offer', b'decline offer',
      b'install additional software', b'optional offer', b'partner offer', b'partner software'], 2, None),
    (10, "changes another browser's homepage or search engine",
     [b'default_search_provider', b'defaultsearchprovidersearchurl', b'homepage_is_newtabpage', b'browser.startup.homepage',
      b'restore_on_startup', b'urls_to_restore_on_startup', b'keyword.url', b'secure preferences'], 1, BROWSER_PROFILES),
    (10, 'can make browsers install extensions you cannot remove (browser policy)', [b'extensioninstallforcelist'], 1, None),
    (8, 'uses alarming wording to sell a "PC fix" (scareware style)',
     [b'errors found', b'registry errors', b'your pc is at risk', b'fix all errors', b'junk files found', b'problems found',
      b'buy now to fix', b'activate to fix', b'register to fix', b'issues detected', b'your computer is slow'], 3, None),
]


def pup_checks(r, blob):
    """blob: the file's lower-case bytes (a program's strings or a script's text)."""
    for pts, text, needles, need, also in PUP_RULES:
        hits = contains_any(blob, needles)
        if len(hits) >= need and (also is None or contains_any(blob, also)):
            add(r, pts, 'potentially unwanted: ' + text)
            r['pup'] = True

TOOLKIT_NORMAL = {'can record keystrokes', 'can take screenshots and read the clipboard'}
INPUT_METHOD = {'immgetcontext', 'immreleasecontext', 'immsetcompositionwindow', 'immsetcompositionfont',
                'immgetcompositionstring', 'immsetopenstatus', 'immgetopenstatus'}
INJECT_START = {'createremotethread', 'createremotethreadex', 'virtualallocex', 'queueuserapc', 'ntunmapviewofsection',
                'zwunmapviewofsection', 'rtlcreateuserthread', 'ntcreatethreadex', 'ntqueueapcthread',
                'ntwritevirtualmemory', 'nwritevirtualmemory'}

STR_RULES = [
    (8, 'mentions browser password/cookie databases', [b'login data', b'\\local state', b'network\\cookies',
                                                      b'logins.json', b'key4.db', b'cookies.sqlite', b'web data'], 3),
    (10, 'mentions crypto-wallet files or wallet extensions',
     [b'wallet.dat', b'\\exodus\\', b'electrum\\wallets', b'nkbihfbeogaeaoehlefnkodbefgpgknn',
      b'bfnaelmomeimhlpmgjnjophhpkkoljpa', b'atomic\\local storage', b'\\ethereum\\keystore', b'ibnejdfjmmkpcnlpebklmnkoeoihofec'], 2),
    (10, 'mentions Telegram/Discord/Steam login data', [b'telegram desktop\\tdata', b'discord\\local storage',
                                                         b'\\steam\\config\\loginusers', b'ssfn', b'discordcanary'], 2),
    (18, 'contains a Telegram bot or Discord webhook address (common way stolen data is sent)',
     [b'api.telegram.org/bot', b'discord.com/api/webhooks', b'discordapp.com/api/webhooks'], 1),
    (20, 'contains commands to switch off or blind antivirus', [b'add-mppreference', b'exclusionpath',
                                                               b'disablerealtimemonitoring', b'amsiscanbuffer',
                                                               b'amsiinitfailed', b'disableantispyware'], 1),
    (30, 'contains commands that delete backups / restore points (ransomware)',
     [b'vssadmin delete shadows', b'vssadmin.exe delete shadows', b'shadowcopy delete',
      b'recoveryenabled no', b'wbadmin delete catalog'], 1),
    (8, 'contains commands to start itself automatically', [b'currentversion\\run', b'schtasks /create',
                                                           b'schtasks.exe /create', b'\\start menu\\programs\\startup'], 1),
    (10, 'contains hidden / encoded PowerShell commands', [b'-encodedcommand', b'powershell -e ', b'powershell.exe -e ',
                                                          b'-windowstyle hidden', b'frombase64string', b'downloadstring(',
                                                          b'invoke-expression'], 2),
    (8, 'checks whether it runs inside a virtual machine or sandbox (to hide from analysts)',
     [b'vboxservice', b'vmtoolsd', b'sbiedll.dll', b'wine_get_unix_file_name', b'cuckoomon', b'vmware tools'], 2),
    (12, 'mentions ransom-note wording', [b'your files have been encrypted', b'decrypt your files', b'bitcoin wallet',
                                         b'.onion', b'tor browser'], 2),
]


def ver_string(m, key, lo, hi):
    k = key.encode('utf-16-le') + b'\x00\x00'
    try:
        i = m.find(k, lo, hi)
    except TypeError:
        i = bytes(m[lo:hi]).find(k)
        i = i + lo if i >= 0 else -1
    if i < 0:
        return ''
    j = i + len(k)
    while j < hi and bytes(m[j:j + 2]) == b'\x00\x00' and j < i + len(k) + 6:
        j += 2
    end = j
    while end < min(hi, j + 400) and bytes(m[end:end + 2]) != b'\x00\x00':
        end += 2
    return bytes(m[j:end]).decode('utf-16-le', 'replace').strip()


def analyze_pe(r, m, size, truncated=False):
    d = r['details']
    try:
        e = struct.unpack_from('<I', m, 0x3c)[0]
        if e <= 0 or e > len(m) - 248 or bytes(m[e:e + 4]) != b'PE\x00\x00':
            add(r, 12, 'program header is damaged or deliberately malformed')
            return
        machine, nsec, ts = struct.unpack_from('<HHI', m, e + 4)
        optsz, chars = struct.unpack_from('<HH', m, e + 20)
        opt = e + 24
        pe64 = struct.unpack_from('<H', m, opt)[0] == 0x20b
        subsystem, dllch = struct.unpack_from('<HH', m, opt + 68)
        nrva_off = opt + (108 if pe64 else 92)
        nrva = min(struct.unpack_from('<I', m, nrva_off)[0], 16)
        dirs = [struct.unpack_from('<II', m, nrva_off + 4 + 8 * i) for i in range(nrva)] + [(0, 0)] * (16 - nrva)
        secs = []
        so = opt + optsz
        for i in range(min(nsec, 96)):
            s = so + 40 * i
            nm = bytes(m[s:s + 8]).rstrip(b'\x00')
            vs, va, rs, rp = struct.unpack_from('<IIII', m, s + 8)
            ch = struct.unpack_from('<I', m, s + 36)[0]
            secs.append((nm, vs, va, rs, rp, ch))
    except struct.error:
        add(r, 12, 'program header is damaged or deliberately malformed')
        return
    is_dll, dotnet = bool(chars & 0x2000), dirs[14][1] > 0
    driver = subsystem == 1
    try:
        size_code, entry = struct.unpack_from('<I', m, opt + 4)[0], struct.unpack_from('<I', m, opt + 16)[0]
    except struct.error:
        size_code = entry = 1
    # A .NET metadata file (a .winmd, for one): a list of names with no code and no starting point. Nothing in it
    # can run, so a maker's name on it without a signature is not a program passing itself off as theirs.
    r['no_code'] = bool(dotnet and is_dll and not size_code and not entry)
    d['program'] = f"{'64' if pe64 else '32'}-bit {'driver' if driver else 'DLL' if is_dll else 'program'}" \
                   f"{' (.NET)' if dotnet else ''}"
    if ts:
        try:
            dt = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
            d['built'] = dt.strftime('%Y-%m-%d')
            if dt > datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2) and not dotnet:
                add(r, 4, 'build date is in the future (faked or reproducible build)')
        except (OverflowError, OSError, ValueError):
            pass
    if driver and user_writable(r['path']):
        add(r, 25, 'kernel driver stored in a user folder (real drivers live in Windows\\System32\\drivers)')
    # sections
    packed, wx, hi, hi_res = set(), [], [], []
    end_img = 0
    res_at = dotnet_resources(m, dirs, secs) if dotnet else None
    for nm, vs, va, rs, rp, ch in secs:
        if nm in PACKERS:
            packed.add(PACKERS[nm])
        if rs and rp < len(m):
            end_img = max(end_img, rp + rs)
            n = min(rs, len(m) - rp)
            name = nm.decode('latin1', 'replace') or '?'
            if res_at and rp <= res_at[0] and res_at[0] + res_at[1] <= rp + n:
                # A .NET program keeps the files built into it (pictures, a zip of its own parts) in the same section
                # as its code. Those are data: measured together with the code they made every such program look
                # packed. So the code is measured without them, and compressed built-in files are reported as what
                # they are, for far fewer points.
                a, b = res_at[0] - rp, rp + n - res_at[0] - res_at[1]
                code = (sample(m, rp, a, MB // 2) if a > 0 else b'') + (sample(m, res_at[0] + res_at[1], b, MB // 2) if b > 0 else b'')
                ent = entropy(code)
                if res_at[1] >= 64 * 1024 and entropy(sample(m, res_at[0], res_at[1])) > 7.2:
                    hi_res.append(name)
            else:
                ent = entropy(sample(m, rp, n))
            if ch & 0x20000000 and ent > 7.2:
                hi.append(name)
        if ch & 0x80000000 and ch & 0x20000000:
            wx.append(nm.decode('latin1', 'replace') or '?')
    if packed:
        add(r, 18, f'packed/encrypted with {", ".join(sorted(packed))} to hide its code')
    if wx:
        add(r, 12, f'has code sections that can rewrite themselves ({", ".join(wx[:3])})')
    if hi:
        add(r, 12, f'its code is compressed or encrypted (high entropy in {", ".join(hi[:3])})')
    elif hi_res:
        add(r, 3, 'has compressed or encrypted files built into it (.NET resources) - common in ordinary apps, '
                  'and one way to carry a hidden second program')
    # overlay (data glued after the program)
    str_end = len(m)
    bundle = dotnet_bundle(m, end_img) if end_img and not truncated else None
    host = not bundle and not truncated and dotnet_empty_host(m, end_img, size)
    if bundle:
        d['type'] = '.NET single-file app'
        d['bundled files'] = f'{len(bundle):,}'
        str_end = end_img                           # the app's files are checked on their own, not as this program's text
    elif end_img and not truncated:
        cert_off, cert_sz = dirs[4]
        overlay = size - end_img
        if cert_sz and cert_off >= end_img:
            overlay -= cert_sz
            extra = cert_table_extra(m, cert_off, cert_sz)
            if extra > 0:
                # hard points: a valid signature must not discount them, the signature is what is being abused
                d['outside the signature'] = human(extra)
                add(r, 15, f'has {human(extra)} of data tucked inside its signature block that the signature does '
                           'not cover - a known way to add to a signed program without breaking the signature', True)
        if overlay > 1 * MB:
            oe = entropy(sample(m, end_img, overlay, 512 * KB))
            d['appended data'] = human(overlay)
            if overlay > 50 * MB and oe < 1.0:
                add(r, 30, f'inflated with {human(overlay)} of empty padding - a trick to exceed antivirus upload/scan size limits')
            elif oe > 7.6:
                add(r, 6, f'carries {human(overlay)} of compressed/encrypted data after the program (normal for installers)')
                str_end = end_img                   # packed payload: no readable strings to find in it
    elif truncated and size > 100 * MB:
        tail = bytes(m[-min(len(m), 1 * MB):])
        if tail.count(0) > len(tail) * 0.98:
            add(r, 30, f'is {human(size)} but mostly empty padding - a trick to get past antivirus size limits')
    # imports
    def rva2off(rva):
        for nm, vs, va, rs, rp, ch in secs:
            if va <= rva < va + max(vs, rs):
                return rp + rva - va
        return rva if secs and rva < secs[0][4] else None

    def cstr(off, mx=256):
        if off is None or off >= len(m):
            return b''
        end = m.find(b'\x00', off, min(len(m), off + mx)) if hasattr(m, 'find') else -1
        return bytes(m[off:end if end != -1 else off + mx])

    host = host and b'DotNetRuntimeInfo' in export_names(m, dirs[0][0], rva2off, cstr)
    funcs, dlls, left = set(), [], IMPORTS_MAX
    try:
        off = rva2off(dirs[1][0]) if dirs[1][0] else None
        step, flag = (8, 1 << 63) if pe64 else (4, 1 << 31)
        for i in range(512):
            if off is None:
                break
            oft, _, _, namerva, ft = struct.unpack_from('<IIIII', m, off + 20 * i)
            if not (oft or namerva or ft):
                break
            dlls.append(cstr(rva2off(namerva)).decode('latin1').lower())
            t = rva2off(oft or ft)
            for j in range(4096):
                if t is None or left <= 0:
                    break
                left -= 1
                val = struct.unpack_from('<Q' if pe64 else '<I', m, t + step * j)[0]
                if not val:
                    break
                if val & flag:
                    continue
                o = rva2off(val & 0x7FFFFFFF)
                if o is not None:
                    funcs.add(cstr(o + 2, 128).decode('latin1').lower())
    except struct.error:
        pass
    d['imports'] = f'{len(dlls)} libraries, {len(funcs)} functions'
    if not dotnet and not driver and len(funcs) < 8 and (hi or packed or wx):
        add(r, 15, 'imports almost nothing and hides its real code - typical of packed malware')
    # Windows has two spellings of most functions (...A for ANSI text, ...W for Unicode); the rules name them once
    anyform = funcs | {f[:-1] for f in funcs if len(f) > 6 and f[-1] in 'aw'}
    # A window toolkit (Tk, Qt, GTK, wxWidgets...) is a DLL that draws its own windows and offers hundreds of
    # functions to other programs. Keyboard hooks and copying the screen are part of that job, so those two reasons
    # count half there. A keylogger is rarely a library exporting hundreds of functions.
    exports = 0
    if is_dll and dirs[0][0]:
        try:
            eo = rva2off(dirs[0][0])
            exports = struct.unpack_from('<I', m, eo + 24)[0] if eo is not None else 0
        except struct.error:
            exports = 0
    own_window = {'registerclass', 'registerclassex'} & anyform and {'createwindowex', 'createwindow'} & anyform
    toolkit = is_dll and exports >= 200 and own_window
    # A program with a text window of its own (a terminal, an editor) follows the keyboard and uses the clipboard
    # and its own drawing surface for that window. What marks it out is support for typing in languages that need
    # an input method, which is work no key recorder does. Those two reasons count half there.
    text_window = not is_dll and own_window and len(INPUT_METHOD & anyform) >= 3
    # A debugging tool starts another program, steps through it and changes its memory. It works through Windows's
    # debugging calls and has none of the calls that start code inside a program that is already running.
    debugger = {'waitfordebugevent', 'continuedebugevent'} <= anyform and not INJECT_START & anyform
    engine = not is_dll and any(nm == b'CPADinfo' for nm, *_ in secs) and \
        chromium_engine(export_names(m, dirs[0][0], rva2off, cstr), size)
    if engine:
        d['built on'] = r['engine'] = engine
    for pts, text, names, need in API_RULES:
        if len(anyform & names) >= need:
            if toolkit and text in TOOLKIT_NORMAL:
                pts, text = pts // 2, text + ' (normal for a window toolkit library, so it counts less)'
            elif text_window and text in TOOLKIT_NORMAL:
                pts, text = pts // 2, text + ' (normal for a program with a text window of its own, so it counts less)'
            elif debugger and text.startswith('can write code into other running programs'):
                pts, text = pts // 2, text + ' (normal for a debugging tool, so it counts less)'
            elif (bundle or host) and text in RUNTIME_NORMAL:
                pts, text = pts // 2, text + ' (normal for the .NET runtime built into single-file apps, so it counts less)'
            elif engine and text in ENGINE_NORMAL:
                pts, text = pts // 2, text + ' (normal for the browser engine built into this program, so it counts less)'
            add(r, pts, text)
    # strings
    blob = bytes(m[:min(str_end, STR_NEAR)]).lower()
    far = set()
    if str_end > STR_NEAR:                          # a very large program: the rest is searched a piece at a time
        far = far_hits(m, STR_NEAR, min(str_end, STR_FAR),
                       {n for rule in STR_RULES for n in rule[2]} | {x.encode() for x in IOCS['strings']})
        if str_end > STR_FAR:                       # said in the details; finalize() decides whether it matters
            r['text_cut'] = True
            d['text checked'] = f'the first {human(STR_FAR)} of {human(str_end)}'
    for pts, text, needles, need in STR_RULES:
        hits = contains_any(blob, needles)
        hits += [n.decode('latin1') for n in needles if n in far and n.decode('latin1') not in hits]
        if (bundle or host) and hits == ['amsiscanbuffer']:
            continue                                # the .NET runtime asks antivirus (AMSI) to check what it loads
        if len(hits) >= need:
            add(r, pts, f'{text} ({", ".join(hits[:3])})')
    pup_checks(r, blob)
    iocs = [s for s in IOCS['strings'] if s.encode() in blob or s.encode() in far]
    if iocs:
        add(r, 45, f'contains text found in malware samples ({", ".join(iocs[:3])})', True)
    # version info
    rs_lo, rs_hi = 0, 0
    for nm, vs, va, rs, rp, ch in secs:
        if nm == b'.rsrc':
            rs_lo, rs_hi = rp, min(len(m), rp + rs)
    if rs_hi:
        comp = ver_string(m, 'CompanyName', rs_lo, rs_hi)
        prod = ver_string(m, 'ProductName', rs_lo, rs_hi)
        orig = ver_string(m, 'OriginalFilename', rs_lo, rs_hi)
        r['original_name'] = (orig or '')[:80]
        desc = ver_string(m, 'FileDescription', rs_lo, rs_hi)
        if (bundle or host) and (orig or '').lower() in RUNTIME_HOST_NAMES:
            # the version text belongs to Microsoft's runtime host, not to the app; not a claim to be Microsoft
            d['runtime'] = f'{prod or ".NET"} ({orig})'[:80]
            comp = prod = orig = desc = None
            r['original_name'] = ''
        if comp:
            d['company'] = r['company'] = comp[:80]
        if prod:
            d['product'] = prod[:80]
        if desc:
            d['description'] = desc[:80]
        if orig:
            d['original name'] = orig[:80]
            on, fn = orig.lower(), r['name'].lower()
            if on.endswith(('.exe', '.dll')) and os.path.splitext(on)[0] not in fn and \
                    os.path.splitext(on)[0].replace(' ', '') not in fn.replace(' ', '') and not fn.startswith('~'):
                add(r, 5, f'was renamed (built as "{orig}")')
                if on in SYSTEM_PROC_NAMES or on in ('psexec.exe', 'procdump.exe', 'nc.exe', 'rclone.exe', 'anydesk.exe'):
                    add(r, 25, f'is a renamed copy of "{orig}" - attackers sometimes rename tools to avoid detection')
        if not (comp or prod or desc) and not is_dll and not bundle and not host:
            add(r, 4, 'has no product or company information')


# ----------------------------------------------------------------------------- scripts, shortcuts, documents
# Ellis's own installed files: Aegis does not judge the running copy of Ellis (an unsigned, packed Python program
# looks much like the packed malware the model learned from). Every other check still applies to them.
OWN_DIR = os.path.normcase(os.path.dirname(os.path.abspath(sys.executable))) if getattr(sys, 'frozen', False) else None
# Since 1.7.0 the window (Ellis.exe) and the engine are two programs in two folders, and the rule above only covered
# the engine's: Ellis.exe itself got "Aegis: 70.9% similar to malware" in its details. The window names its own file
# when it starts the engine.
OWN_UI = os.path.normcase(os.path.abspath(os.environ['ELLIS_UI_EXE'])) \
    if getattr(sys, 'frozen', False) and os.environ.get('ELLIS_UI_EXE') else None


def own_file(path):
    """Is this one of the running Ellis's own program files (not something inside an archive)?"""
    if not path or '!' in path:
        return False
    p = os.path.normcase(os.path.abspath(path))
    return bool(OWN_DIR and os.path.dirname(p) == OWN_DIR) or bool(OWN_UI and p == OWN_UI)


def aegis_check(r, data, size, path=None):
    """Aegis, the offline learned check (aegis.py): soft points only, so a valid signature discounts them and they
    never outweigh or replace hard evidence. Nothing leaves the PC."""
    if own_file(path):
        return
    try:
        import aegis
        res = aegis.score(data, size)
        if res is None:
            return
        p, why = res
        r['details']['Aegis'] = f'{p:.1%} similar to malware'
        found = aegis.reason(p, why)
        if found:
            add(r, found[0], found[1])
    except Exception:
        pass            # a learned score is a bonus: never let it stop the scan


def needed_literals(pattern):
    """Speed only. Pieces of plain text such that every match of the regex contains at least one of them, or None
    when that cannot be worked out. A text with none of the pieces cannot match, and looking for plain text is many
    times faster than running the regex. Worked out from the parsed pattern, and only from parts a match must have:
    a run of plain characters, every branch of an alternation, a group, a repeat of at least one. Anything else
    (optional parts, character classes, look-arounds, case-insensitive patterns) is ignored, which only ever makes
    the answer less useful, never wrong. tests/test_rule_speed.py checks it against every rule."""
    try:
        from re import _parser as sp, _constants as sc
    except ImportError:                             # Python before 3.11
        import sre_parse as sp, sre_constants as sc
    try:
        tree = sp.parse(pattern)
    except Exception:
        return None
    if tree.state.flags & re.IGNORECASE:
        return None
    repeats = {sc.MAX_REPEAT, sc.MIN_REPEAT} | ({sc.POSSESSIVE_REPEAT} if hasattr(sc, 'POSSESSIVE_REPEAT') else set())

    def better(a, b):
        if a is None or b is None:
            return a if b is None else b
        ka, kb = (min(map(len, a)), -len(a)), (min(map(len, b)), -len(b))
        return a if ka >= kb else b

    def need(seq):
        best, run = None, []

        def end_run():
            nonlocal best, run
            if run:
                best = better(best, frozenset((''.join(run),)))
                run = []
        for op, av in seq:
            if op is sc.LITERAL:
                run.append(chr(av))
                continue
            end_run()
            if op is sc.SUBPATTERN:
                if not (av[1] or av[2]):            # no flags switched on or off inside the group
                    best = better(best, need(av[3]))
            elif op is sc.BRANCH:
                parts = [need(x) for x in av[1]]
                if all(x is not None for x in parts):
                    best = better(best, frozenset().union(*parts))
            elif op in repeats and av[0] >= 1:
                best = better(best, need(av[2]))
            elif hasattr(sc, 'ATOMIC_GROUP') and op is sc.ATOMIC_GROUP:
                best = better(best, need(av))
        end_run()
        return best
    out = need(tree)
    return tuple(sorted(out)) if out else None


_NEEDED = {}


def present(rx, t, seen=None):
    """rx.search(t) is not None, for a compiled regex, answered faster when it can be: first the plain pieces every
    match must contain (needed_literals), then the regex itself. `seen` is an optional dict kept for one text, so a
    pattern used by several rules is looked for once."""
    key = rx.pattern
    if seen is not None:
        hit = seen.get(key)
        if hit is not None:
            return hit
    lits = _NEEDED.get(key, 0)
    if lits == 0:
        lits = _NEEDED[key] = needed_literals(key)
    hit = (lits is None or any(x in t for x in lits)) and rx.search(t) is not None
    if seen is not None:
        seen[key] = hit
    return hit


class Near:
    r"""Pattern, then within `gap` characters another pattern, and so on: Near(a, (300, 'line'), b, (600, 'any'), c).

    A regex like a[^\n]*b or a[\s\S]{0,600}?b retries the whole gap from every `a`, so a file that repeats `a`
    a million times on one line takes minutes. Here each pattern is found once over the whole text and the gaps are
    checked with a binary search, so the time grows only with the size of the text. Gap kinds: 'any' (anything),
    'line' (no line break) and 'url' (no space or quote)."""
    _BREAKS = {'line': re.compile(r'\n'), 'url': re.compile(r'[\s"\']'), 'any': None}

    def __init__(self, *parts):
        self.steps = [re.compile('(?=(' + x + '))') for x in parts[::2]]
        self.gaps = list(parts[1::2])
        self.plain = [re.compile(x) for x in parts[::2]]        # the same patterns without the look-ahead

    def search(self, t, seen=None):
        # Speed only: a chain can be found only if every one of its patterns is somewhere in the text, and present()
        # answers that many times faster than the look-ahead scan below. Many chains share a pattern, so `seen`
        # (one dict per text) remembers each answer. Nearly all ordinary scripts stop here.
        for rx in self.plain:
            if not present(rx, t, seen):
                return False
        cur = sorted({m.end(1) for m in self.steps[0].finditer(t)})
        for (gap, kind), step in zip(self.gaps, self.steps[1:]):
            if not cur:
                return False
            found = [(m.start(), m.end(1)) for m in step.finditer(t)]
            starts = [a for a, _ in found]
            brk, nxt = self._BREAKS[kind], set()
            for e in cur:
                i = bisect.bisect_left(starts, e)       # the nearest next match after e, if close enough
                if i < len(starts) and starts[i] - e <= gap and not (brk and brk.search(t, e, starts[i])):
                    nxt.add(found[i][1])
            cur = sorted(nxt)
        return bool(cur)


def rule_hit(rx, t, seen=None):
    """Whether one SCRIPT_RULES pattern (a regex, a Near chain, or a tuple of either) is found in the text. `seen` is
    an optional dict kept for one text, so a pattern shared by several chains is looked for once (Near.search)."""
    if isinstance(rx, tuple):
        return any(rule_hit(x, t, seen) for x in rx)
    return rx.search(t, seen) if isinstance(rx, Near) else present(re.compile(rx), t, seen)


L, A = (300, 'line'), (600, 'any')
_RUNS = (r'\biex\b|invoke-expression|start-process|\.run\b|shellexecute|rundll32|regsvr32|msiexec|\.exe\b|\bexec\s*\(|'
         r'subprocess|os\.system|child_process|\|\s{0,20}(iex|sh|bash|cmd)')
_DL = (r'downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient|'
       r'start-bitstransfer')
_DL_ANY = _DL + r'|curl(\.exe)?\s|wget\s|urllib\.request|requests\.get|urlretrieve'
_PROG_EXT = r'\.(exe|msi|ps1|bat|cmd|vbs|hta|dll|scr)\b'
_PROG_URL = r'https?://[^\s"\'<>]{1,300}' + _PROG_EXT
# A script that only contains a download somewhere and starts a program somewhere else (a build script that fetches a
# zip and later runs the compiler, a data loader that calls a tool) is everyday code. It gets a few points, not the
# 25 of the rule below, which wants the download and the run tied together.
DOWNLOAD_AND_STARTS = (10, 'downloads from the internet and also starts programs', (
    Near(_DL + r'|bitsadmin[^\n]{0,30}/transfer|certutil[^\n]{0,40}-urlcache|msxml2\.(server)?xmlhttp|'
         r'winhttp\.winhttprequest|urllib\.request|requests\.get', A, _RUNS),
    Near(r'curl(\.exe)?\s', L, r'https?:', A, _RUNS),
    Near(r'wget\s', L, r'https?:', A, _RUNS)))
# PowerShell accepts any unambiguous start of a parameter name (-e, -ec, -enc, -enco ...), "/" or a typographic dash in
# place of "-", and quotes around the value.
_DASH = '[-/\u2013\u2014\u2015]'
_ENC_ARG = _DASH + '(?:' + '|'.join(sorted({'encodedcommand'[:i] for i in range(1, 15)} | {'ec'}, key=len, reverse=True)) + ')'
_WIN_ARG = _DASH + '(?:' + '|'.join(sorted(('windowstyle'[:i] for i in range(1, 12)), key=len, reverse=True)) + ')'
# Each rule is (points, reason, pattern); a pattern is a regex, or a tuple of regexes and Near chains (any one hits).
SCRIPT_RULES = [
    (25, 'downloads something from the internet and runs it', (
        # the download is run straight from memory: iex (...download...)  /  download ... | iex
        Near(r'\biex\b|invoke-expression', L, _DL),
        Near(_DL, L, r'\|\s{0,20}(iex|invoke-expression)\b'),
        Near(_DL, (300, 'any'), r'\biex\b|invoke-expression'),        # kept in a variable, run a line or two later
        Near(r'curl(\.exe)?\s|wget\s', L, r'https?:', L, r'\|\s{0,20}(iex|sh|bash|cmd|powershell|pwsh|python)\b'),
        # what is downloaded is a program or script, and something is run afterwards
        Near(_DL_ANY, L, _PROG_EXT, A, _RUNS),
        Near(_DL_ANY, A, _PROG_URL, A, _RUNS),
        Near(_PROG_URL, A, _DL_ANY, A, _RUNS),
        # Windows tools that have no everyday reason to download in a script
        Near(r'bitsadmin[^\n]{0,30}/transfer|certutil[^\n]{0,40}-urlcache|msxml2\.(server)?xmlhttp|'
             r'winhttp\.winhttprequest', A, _RUNS),
        # Python that runs what it fetched
        Near(r'\bexec\s*\(|\beval\s*\(', L, r'urlopen\(|requests\.get\(|urllib\.request'),
        Near(r'urlopen\(|requests\.get\(', (300, 'any'), r'\bexec\s*\(|\beval\s*\('))),
    (15, 'runs hidden or encoded commands', (
        _ENC_ARG + r'\s+["\']?[a-z0-9+/=]{40,}|' + _WIN_ARG + r'\s+["\']?h(i(d(d(e(n)?)?)?)?)?\b|frombase64string|'
        r'\[convert\]::frombase64',
        Near(r'powershell|pwsh', L, _WIN_ARG + r'\s+1\b'),         # -WindowStyle 1 is Hidden
        # decoding is everyday code in JavaScript and Python; it counts only when the decoded text is run
        Near(r'\beval\s*\(|\bexec\s*\(|new\s+function\s*\(', (80, 'line'),
             r'\batob\(|base64\.b64decode|buffer\.from\([^)]{0,200}base64'),
        # ...or stored in a name first and that name is then run. A decode and an unrelated "new Function" close
        # together (any minified library) is not that.
        r'\b([a-z_$][\w$]{0,40})\s*=\s*(?:window\.|self\.|globalthis\.)?(?:atob\(|base64\.b64decode\(|buffer\.from\()'
        r'[\s\S]{0,300}?(?:\beval|\bexec|new\s+function)\s*\(\s*\1\b')),
    (25, 'tries to switch off or blind antivirus', (
        r'amsiutils|amsiinitfailed|amsiscanbuffer|disableantispyware|disablerealtimemonitoring\s+(\$true|1)',
        Near(r'add-mppreference|set-mppreference', L, r'-exclusion'),
        Near(r'set-mppreference', L, r'-disable\w{0,40}\s{1,10}(\$true|1)\b'))),
    (12, 'sets up automatic start (scheduled task, Run key, service or Startup folder)',
     r'(schtasks(\.exe)?\s+/create|register-scheduledtask|new-scheduledtaskaction|currentversion[\\/]{1,2}run|'
     r'start menu[\\/]{1,2}programs[\\/]{1,2}startup|new-service\s|sc(\.exe)?\s+create\s)'),
    (35, 'deletes backups or restore points (ransomware behaviour)', (
        r'vssadmin(\.exe)?\s+delete\s+shadows|shadowcopy\s+delete',
        Near(r'bcdedit', L, r'recoveryenabled\s+no'),
        Near(r'wbadmin', L, r'delete\s+catalog'))),
    (15, 'abuses built-in Windows tools to run code', (
        r'mshta(\.exe)?\s+["\']?(https?:|vbscript:|javascript:)',
        Near(r'regsvr32', L, r'/i:\s{0,10}https?'),
        Near(r'rundll32', L, r'javascript:|https?:|appdata'),
        Near(r'msiexec', L, r'/q', L, r'https?:'),
        Near(r'cmstp', L, r'/s'),
        Near(r'installutil', L, r'/u'),
        Near(r'forfiles', L, r'/c'),
        Near(r'odbcconf', L, r'/a'),
        Near(r'msbuild', L, r'\.(xml|csproj)'),
        Near(r'wmic', L, r'process\s+call\s+create'))),
    (20, 'reads browser passwords, cookies or crypto wallets',
     r'(login data|cookies\.sqlite|logins\.json|key4\.db|wallet\.dat|[\\/"\']local state\b|browser_cookie3|'
     r'cryptunprotectdata|win32crypt)'),
    (15, 'sends data to a Telegram bot or Discord webhook', r'(api\.telegram\.org/bot|discord(app)?\.com/api/webhooks)'),
    (12, 'goes after Discord, Steam or Telegram sessions',
     r'(discord[^\n]{0,40}(local storage|leveldb)|\\steam\\config\\loginusers|tdata[\\/]|ssfn\d)'),
    (12, 'weakens Windows security settings', (
        r'enablelua[^\n]{0,20}\b0\b|consentpromptbehavioradmin|set-executionpolicy\s+(bypass|unrestricted)(?![^\n#;|&]{0,80}-scope\s+process)',
        Near(r'netsh\s+(adv)?firewall\s+set', L, r'off|disable'),
        Near(r'set-netfirewallprofile', L, r'-enabled\s+(false|\$false)'),
        Near(r'reg(\.exe)?\s+add', L, r'\\run\b|image file execution|winlogon'))),
    (10, 'builds and runs code on the fly',
     r'(\beval\s*\(|\bexec\s*\(\s*(compile|base64|zlib|marshal|__import__)|marshal\.loads|invoke-expression\s*\(|\biex\s*\(|'
     r'\[scriptblock\]::create|activexobject\(["\']wscript\.shell|createobject\(["\']wscript\.shell["\']\)\.run)'),
    (8, 'contacts a bare IP address or anonymous file/paste host', (
        r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|pastebin\.com/raw|paste\.ee/r|transfer\.sh|gofile\.io|\.onion\b|'
        r'ngrok(-free)?\.(io|app)|trycloudflare\.com',
        Near(r'raw\.githubusercontent\.com', (300, 'url'), r'\.(exe|ps1|bat|dll)'))),
    (35, 'ClickFix trick: tells you to paste a command into Win+R or a terminal', (
        Near(r'win(dows)?\s{0,5}(key)?\s{0,5}\+\s{0,5}r|press\s{1,5}ctrl\s{0,5}\+\s{0,5}v', (400, 'any'),
             r'verify|captcha|human|robot|fix|enter'),
        Near(r'navigator\.clipboard\.writetext', (1500, 'any'), r'powershell|mshta|cmd\s{0,5}/c|curl|iwr|irm'))),
    (15, 'adds a user or opens remote access', (
        r'net\s+user\s+\S{1,64}\s+\S{1,128}\s+/add|net\s+localgroup\s+administrators\s+\S{1,64}\s+/add|'
        r'fdenytsconnections[^\n]{0,20}\b0\b|enable-psremoting|screenconnect|ngrok\s+tcp',
        Near(r'anydesk', L, r'--install'))),
    # Assembly.Load given bytes (decoded, downloaded or held in a variable) runs a program that never exists as a
    # file. Loading a named library - Load("System.Windows.Forms, ..."), LoadWithPartialName, Add-Type - is not that.
    (15, 'loads a program straight into memory, so there is no file to check',
     r'assembly\]::load\s*\(\s*(\$|\(|\[(system\.)?convert\]|\[byte|\[(system\.)?io\.file\])'),
    (15, 'clears Windows event logs (hides what was done)',
     r'(wevtutil(\.exe)?\s+(cl|clear-log)\s|clear-eventlog\s|remove-eventlog\s|\.clearlog\s*\(\s*\))'),
]
CLICKFIX_RULE = SCRIPT_RULES[12][2]
# For the command line of a running program or a start-up entry only, on top of SCRIPT_RULES (analyze_command). A script
# or a manual may well mention these; a command line that has them is doing it. A reason that SCRIPT_RULES has too is
# counted once.
_C = (40000, 'any')                             # longer than any command line Windows can start
_CERT_DL = _DASH + r'(urlcache|verifyctl)\b'
# an address to download from: not Windows' own list of trusted roots, and not the "delete" that empties the cache (as
# the last word: a file to save to can be called delete.txt)
_CERT_URL = r'\b(?:https?|ftp)://(?!ctldl\.windowsupdate\.com/)[^\s"\']++["\']?+(?!\s+["\']?delete["\']?\s*(?:$|[&|<>)"\']))'
_TASK, _TASK_SET = r'\bschtasks\b', r'[-/](create|change)\b'
COMMAND_RULES = [
    (25, 'uses certutil, a Windows tool for certificates, to download a file', (
        Near(r'\bcertutil\b', _C, _CERT_DL, _C, _CERT_URL), Near(r'\bcertutil\b', _C, _CERT_URL, _C, _CERT_DL))),
    (45, 'runs script code through rundll32, a known attack trick',
     Near(r'\brundll32\b', _C, r'\b(java|vb)script:|\brunhtmlapplication\b')),
    (12, SCRIPT_RULES[3][1], Near(_TASK, _C, _TASK_SET)),
    (15, 'sets up a scheduled task that runs a script from a folder for temporary or shared files',
     Near(_TASK, _C, _TASK_SET, _C, r'[-/]tr\b', _C,
          r'(\\temp\\|%temp%\\|%tmp%\\|\\users\\public\\|%public%\\|\\downloads\\|\\programdata\\|%programdata%\\)[^"\n]{0,300}'
          r'\.(ps1|vbs|vbe|js|jse|wsf|hta|bat|cmd|sct)\b')),
]

_B64_GAPS = re.compile(r'[^a-z0-9+/]+')


def longest_b64_run(t):
    """Length of the longest run of base64 letters in (lower-case) text, in one pass. A regex such as
    [a-z0-9+/]{1500,} retries from every letter of every shorter run, which takes minutes on a crafted file."""
    return max(map(len, _B64_GAPS.split(t)), default=0)


def obfuscation_checks(r, t, prefix=''):
    hits = []
    if len(re.findall(r'\[char\]\s*\d+', t)) >= 15:
        hits.append('character-code strings')
    if len(re.findall(r'chrw?\(\s*\d+\s*\)', t)) >= 20:
        hits.append('chr() strings')
    if len(re.findall(r'%[a-z_0-9]+:~-?\d+,\d+%', t)) >= 15:
        hits.append('batch substring tricks')
    # p^o^w^e^r^s^h^e^l^l: cmd.exe drops the carets, a search for the word does not find it. Three letters in a row
    # each split by a caret is not how anyone writes a line continuation or escapes an ampersand.
    if (prefix or ext_of(r.get('name') or r.get('path') or '') in ('bat', 'cmd')) and len(re.findall(r'[a-z]\^[a-z]\^[a-z]', t)) >= 3:
        hits.append('caret-split commands')
    if len(re.findall(r'\w`\w', t)) >= 20 and \
            ext_of(r.get('name') or r.get('path') or '') not in ('js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'html', 'htm', 'vue'):
        hits.append('PowerShell backtick tricks')      # (backticks are ordinary string quotes in JavaScript)
    if longest_b64_run(t) >= 1500:
        hits.append('large hidden base64 block')
    if len(re.findall(r'["\']\s*\+\s*["\']', t)) >= 60:
        hits.append('strings chopped into pieces')
    elif len(re.findall(r'["\'][a-z0-9.]{1,4}["\']\s*[+&]\s*(?=["\'][a-z0-9.]{1,4}["\'])', t)) >= 12:
        hits.append('words chopped into pieces of a few letters')
    if len(re.findall(r'["\'](?:\{\d\}){2,}["\']\s*-f\s', t)) >= 1 and re.search(r'[&.]\s*\(\s*["\'(]', t):
        hits.append('command name assembled with the format operator')
    if _IEX_ALIAS.search(t):
        hits.append('command name picked out of a system variable')
    if len(re.findall(r'\[char\]\s*\(?\s*(?:0x[0-9a-f]+|\d+)', t)) + 3 * len(re.findall(r'\[char\[\]\]', t)) >= 15 \
            and 'character-code strings' not in hits:
        hits.append('character-code strings')
    if len(re.findall(r'fromcharcode\(', t)) >= 8 or re.search(r'fromcharcode\((?:\s*\d+\s*,){30}', t):
        hits.append('character-code strings (JavaScript)')
    if hits:
        add(r, 12 + 4 * (len(hits) - 1), prefix + 'heavily disguised code (' + ', '.join(hits) + ')')


_CONCAT = re.compile(r"""'\s*\+\s*'|"\s*[+&]\s*\"""")
_FORMAT = re.compile(r"""["']((?:\{\d\})+)["']\s*-f\s*((?:["'][^"'\n]{0,200}["']\s*,\s*){0,9}["'][^"'\n]{0,200}["'])""")
_IEX_ALIAS = re.compile(r"""\$env:comspec\[\s*4\s*,\s*(?:15|24|26)\s*,\s*25\s*\]\s*-join\s*(?:''|"")|"""
                        r"""\$pshome\[\s*(?:4|21)\s*\]\s*\+\s*\$pshome\[\s*(?:30|34)\s*\]\s*\+\s*["']x["']|"""
                        r"""\$shellid\[\s*1\s*\]\s*\+\s*\$shellid\[\s*13\s*\]\s*\+\s*["']x["']|"""
                        r"""\$verbosepreference\.tostring\(\)\[\s*1\s*,\s*3\s*\]\s*\+\s*["']x["']\s*-join\s*(?:''|"")""")


def _chr(n):
    try:
        c = chr(int(n, 0) if n.startswith('0x') else int(n))
    except (ValueError, OverflowError):
        return ' '
    return c.lower() if ' ' <= c <= '~' and c not in '"\'' else ' '


def unbuild_strings(t, js=False):
    """A copy of a script's text with the usual ways of assembling a word at run time undone, so that the rules can
    read 'MS'+'XM'+'L2', Chr(112) & Chr(111), [char]105+[char]101, ("{1}{0}" -f 'ex','i') and the like as the words
    they become. Nothing is run: only these fixed, harmless rewrites are applied. `t` is lower case."""
    if not js:
        t = t.replace('`', '')
    t = t.replace('^', '')
    # character codes -> quoted characters, which the joining step below then glues together
    t = re.sub(r'\[char\[\]\]\s*\(?\s*((?:(?:0x[0-9a-f]{1,4}|\d{1,5})\s*,\s*){1,2000}(?:0x[0-9a-f]{1,4}|\d{1,5}))\s*\)?',
               lambda m: "'" + ''.join(_chr(x.strip()) for x in m.group(1).split(',')) + "'", t)
    t = re.sub(r'string\.fromcharcode\(\s*((?:(?:0x[0-9a-f]{1,4}|\d{1,5})\s*,\s*){0,2000}(?:0x[0-9a-f]{1,4}|\d{1,5}))\s*\)',
               lambda m: "'" + ''.join(_chr(x.strip()) for x in m.group(1).split(',')) + "'", t)
    t = re.sub(r'\[char\]\s*\(?\s*(0x[0-9a-f]{1,4}|\d{1,5})\)?', lambda m: "'" + _chr(m.group(1)) + "'", t)
    t = re.sub(r'\bchr[w$]?\s*\(\s*(&h[0-9a-f]{1,4}|\d{1,5})\s*\)',
               lambda m: '"' + _chr(m.group(1).replace('&h', '0x')) + '"', t)
    t = _IEX_ALIAS.sub(' iex ', t)

    def fmt(m):
        args = re.findall(r"""["']([^"'\n]{0,200})["']""", m.group(2))
        try:
            return "'" + ''.join(args[int(i)] for i in re.findall(r'\{(\d)\}', m.group(1))) + "'"
        except IndexError:
            return m.group(0)
    t = _FORMAT.sub(fmt, t)
    t = _CONCAT.sub('', t)
    t = _CONCAT.sub('', t)                       # 'a'+''+'b' leaves one more join after the first pass
    return t.replace('""', '')


def analyze_script_text(r, t, prefix=''):
    hits = set()
    # cmd.exe drops carets and PowerShell drops backticks before running a line (po^wer^shell, i`ex), and "" inside a
    # quoted string is nothing. The rules are run on the text as written and on a copy without them.
    js = ext_of(r.get('name') or r.get('path') or '') in ('js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'html', 'htm', 'vue')
    plain = t.replace('^', '').replace('""', '')
    if not js:
        plain = plain.replace('`', '')          # (backticks are ordinary string quotes in JavaScript)
    built = unbuild_strings(t, js)
    texts = [t] + [x for x in dict.fromkeys((plain, built)) if x != t]
    seen = [{} for _ in texts]                  # per text: which chain patterns are in it at all (speed only)
    for text_in, memo in zip(texts, seen):
        for pts, text, rx in SCRIPT_RULES:
            if text not in hits and rule_hit(rx, text_in, memo):
                hits.add(text)
                add(r, pts, prefix + text)
    if SCRIPT_RULES[0][1] not in hits and any(rule_hit(DOWNLOAD_AND_STARTS[2], x, m) for x, m in zip(texts, seen)):
        add(r, DOWNLOAD_AND_STARTS[0], prefix + DOWNLOAD_AND_STARTS[1])
    if ps_hidden_encoded(built):
        add(r, 20, prefix + 'starts PowerShell hidden with an encoded command, so what it does cannot be read')
    obfuscation_checks(r, t, prefix)
    # Disguise is not harmful by itself (minified and packed code is everywhere), and neither is a download or
    # starting a program. Words that only appear once the disguise is undone, and that download or run something,
    # are the combination a dropper has and ordinary code does not.
    if built != plain and any(x[1].startswith(prefix + 'heavily disguised code') for x in r['reasons']):
        prim = r'(?:' + _DL_ANY + r'|\biex\b|invoke-expression|wscript\.shell|shell\.application|msxml2\.|' \
               r'winhttp\.|adodb\.stream|scripting\.filesystemobject|powershell|cmd(?:\.exe)?\s*/c|\.run\b|shellexecute)'
        now, was = ({m.group(0) for m in re.finditer(prim, x)} for x in (built, plain))
        if now - was:
            add(r, 22, prefix + 'the disguise hides commands that download or start something ('
                + ', '.join(sorted(x.strip() for x in now - was)[:3]) + ')')
    for s in IOCS['strings'] | IOCS['domains']:
        if s in t:
            add(r, 45, prefix + f'contains text found in malware samples ({s})', True)


_QUOTED_EXE = re.compile(r'"(?:[^"\n]*\\)?([\w.-]+)\.exe"')


_INNER_QUOTES = re.compile(r'(?<=[\w./:\\-])"+(?=[\w./:\\-])')
_SLASHED_PATH = re.compile(r'(?:\b[a-z]:|%\w+%)[\\/][^\s"\'<>|]*')


def analyze_command(r, cmd):
    """Rates the command line of a running program or a start-up entry. A tool started with its whole path in quotes
    ("C:\\Windows\\System32\\mshta.exe" ...) is rated like its plain name, which is how the rules are written. The
    same for what Windows reads the same way: quotes in the middle of a word, and C:/folder/file."""
    t = str(cmd or '').lower()
    plain = _QUOTED_EXE.sub(r'\1.exe', t)
    same = _SLASHED_PATH.sub(lambda m: m.group(0).replace('/', '\\'), _INNER_QUOTES.sub('', plain))
    for x in dict.fromkeys((t, plain, same)):                           # (a reason found in several counts once: add)
        analyze_script_text(r, x)
        for pts, why, rx in COMMAND_RULES:
            if rule_hit(rx, x):
                add(r, pts, why)


def plain_task_command(r, cmd):
    """True for a schtasks command whose only signs are that it sets up a task and that the task's window is hidden, as
    in an ordinary backup task. The start-up check reports the new task itself, with what it starts."""
    return ({x[1] for x in r['reasons'] if x[0] > 0} <= {SCRIPT_RULES[1][1], SCRIPT_RULES[3][1]}
            and not re.search(_ENC_ARG + r'\s|frombase64', str(cmd or '').lower()))


def analyze_script(r, data, name):
    full = get_text(data, 32 * MB)
    t = full[:4 * MB]
    ext = ext_of(name)
    analyze_script_text(r, t)
    if ext in ('bat', 'cmd') and data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        # cmd.exe does not know this mark: it reads the file byte by byte and runs it, while a UTF-16 reader sees gibberish
        analyze_script_text(r, bytes(data[2:4 * MB]).replace(b'\0', b'').decode('latin1').lower())
        if len(data) > 4 * MB:
            incomplete(r, 'only the first 4 MB of this batch file was read')
    pup_checks(r, t.encode('utf-8', 'replace'))
    # The script host runs all of a script, so a payload after megabytes of comments must be read too. The rules are
    # linear, so the rest is checked in overlapping 4 MB windows.
    for i in range(4 * MB - 8 * KB, len(full), 4 * MB - 8 * KB):
        analyze_script_text(r, full[i:i + 4 * MB])
    if ext in ('url', 'website', 'scf') or 'iconfile=' in t:
        for u in re.findall(r'(?:url|iconfile)\s*=\s*(\S+)', t):
            if u.startswith(('file:', '\\\\', '//')) or re.match(r'^\\\\', u):
                add(r, 25, 'points to a network share - opening the folder can leak your Windows login hash')
            elif u.startswith('http'):
                judge_url(r, u, 'opens', True)
    if ext in ('search-ms', 'library-ms', 'searchconnector-ms', 'settingcontent-ms'):
        if re.search(r'(https?:|\\\\|webdav|@ssl)', t):
            add(r, 30, f'.{ext} file that opens a remote folder - used to make malware look like a local folder')
        if ext == 'settingcontent-ms' and 'deeplink' in t:
            add(r, 30, 'settings shortcut that can launch a program')
    if ext == 'appinstaller' and re.search(r'uri\s*=\s*["\']https?:', t):
        add(r, 15, 'installs an app straight from a website (App Installer abuse)')
    if ext == 'reg':
        if re.search(r'(\\run\]|\\runonce\]|image file execution options|\\winlogon\]|\\windows defender|'
                     r'\\policies\\microsoft\\windows defender|inprocserver32|appinit_dlls)', t):
            add(r, 30, 'registry file that changes start-up, Winlogon, Defender or COM settings')
    if ext == 'hta':
        add(r, 15, 'HTML application (.hta) - runs with full access, rarely used by legitimate software')
    if ext in ('vbs', 'vbe', 'js', 'jse', 'wsf') and r['kind'] == 'script':
        add(r, 5, 'Windows script file (.{}) - a favourite malware format'.format(ext))
    if ext == 'vbe' or ext == 'jse':
        add(r, 10, 'encoded script (.' + ext + ') - hides its code on purpose')


_CMD_RUNS = r'cmd(\.exe)?\b(?:[^|&;]{0,300}?(?<![\w:]))?\s*/[ckr](?![\w\\/.-])'


def analyze_lnk(r, data):
    b = bytes(data[:2 * MB])
    # tabs and line breaks count as part of a string: shortcuts in the wild pad their command with those, not only
    # with spaces, and a string that stopped at the first one lost the command that follows the padding
    strs = [s.decode('utf-16-le', 'replace') for s in re.findall(rb'(?:[\x09-\x0d\x20-\x7e]\x00){4,}', b)]
    strs += [s.decode('latin1') for s in re.findall(rb'[\x09-\x0d\x20-\x7e]{6,}', b)]
    t = ' '.join(strs).lower()
    r['details']['shortcut text'] = ' | '.join(' '.join(s.split()) for s in strs if len(s.strip()) > 3)[:300]
    # cmd takes other switches before the one that runs a command (/q /c, /v:on /c, /d /s /c), /r means /c, and a
    # real shortcut keeps its working folder between the program and its arguments
    if re.search(r'(powershell|pwsh|' + _CMD_RUNS + r'|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|'
                 r'curl(\.exe)?|msiexec|forfiles|conhost)', t):
        # "powershell -File C:\Scripts\backup.ps1" or "wscript C:\Scripts\logon.vbs" is how people make a shortcut to
        # their own script. It runs a file that Ellis rates by itself; nothing is hidden in the shortcut.
        plain = re.search(r'(powershell|pwsh)(\.exe)?\b[^|&;]{0,200}\s-file\s+"?[a-z]:\\[^|&;"]{1,260}\.ps1\b', t) \
            or re.search(r'(wscript|cscript)(\.exe)?"?\s+(//\w+\s+){0,3}"?[a-z]:\\[^|&;"]{1,260}\.(vbs|js|wsf)\b', t)
        tricks = re.search(r'\s-e(nc|ncodedcommand)?\s|\s-c(ommand)?\s|-w(indowstyle)?\s+h|\biex\b|invoke-|https?:|'
                           r'frombase64|downloadstring|mshta|rundll32|regsvr32|certutil|bitsadmin|curl|msiexec|forfiles|'
                           r'conhost|' + _CMD_RUNS + r'|[|&;]', t)
        if plain and not tricks:
            add(r, 10, 'shortcut that runs a script file')
        else:
            add(r, 35, 'shortcut that runs a command line instead of opening a file')
    analyze_script_text(r, t, 'shortcut: ')
    if len(data) > 64 * KB:
        add(r, 12, f'unusually large shortcut ({human(len(data))}) - may carry a hidden payload')
    if re.search(r'\s{100}', t):
        add(r, 15, 'shortcut command padded with a long run of spaces, which pushes the real command out of view in Properties')
    if re.search(r'\\(appdata\\roaming|appdata\\local\\temp|temp|programdata)\\', t) and re.search(r'\.(exe|dll|vbs|js|bat|cmd|ps1)', t):
        add(r, 10, 'shortcut target is a program in a hidden user folder')


def analyze_web(r, data, name):
    t = get_text(data, 16 * MB)
    analyze_script_text(r, t)
    pup_checks(r, t.encode('utf-8', 'replace'))
    if longest_b64_run(t) >= 50000 and re.search(r'(createobjecturl|mssaveoropenblob|\.download\s*=|\bdownload\s*=)', t):
        add(r, 35, 'HTML smuggling: builds a file from hidden data and makes the browser save it')
    m = re.search(r'(?:href|src|url|location(?:\.href)?|window\.open)\s{0,5}[=(]\s{0,5}["\']?\s{0,5}'
                  r'(ms-msdt|search-ms|ms-officecmd|ms-search|ms-appinstaller)\s{0,3}:', t)
    if m:
        add(r, 30, f'web page opens a Windows tool through a "{m.group(1)}:" link - used to run or disguise malware')
    if ext_of(name) == 'svg' and re.search(r'<script|onload\s*=|javascript:', t):
        add(r, 20, 'picture (.svg) that contains script code')
    if '<input' in t and re.search(r'type\s*=\s*["\']?password', t) and re.search(r'action\s*=\s*["\']https?:', t):
        add(r, 20, 'local web page with a password form that sends to a website (phishing)')
    for u in re.findall(r'(?:http-equiv=["\']refresh["\'][^>]{0,300}url=|window\.location(?:\.href)?\s{0,20}=\s{0,20}["\'])(https?://[^"\'>\s]{1,2000})', t)[:5]:
        judge_url(r, u, 'redirects to', True)


def analyze_pdf(r, data):
    b = bytes(data[:16 * MB])
    more, unread = pdf_object_streams(b, 16 * MB, report=True)
    encrypted = bool(re.search(rb'/Encrypt\s+\d+\s+\d+\s+R|/Encrypt\s*<<', b)) and b'/ObjStm' in b
    if encrypted:
        incomplete(r, 'password-protected PDF whose objects are stored encrypted, so what it does when opened could '
                      'not be checked')
    elif unread:
        incomplete(r, f'{unread:,} packed part{"s" if unread != 1 else ""} of this PDF {"were" if unread != 1 else "was"} '
                      'not wholly read (damaged, or more than Ellis reads in one PDF)')
    b += more
    if b'#' in b:               # a name may spell any of its letters as #xx: /J#61vaScript is /JavaScript
        b = re.sub(rb'#([0-9a-fA-F]{2})', lambda m: bytes([int(m.group(1), 16)]), b)
    js = len(re.findall(rb'/JavaScript(?![A-Za-z])|/JS(?=[\s(<\[])', b))
    oa = len(re.findall(rb'/OpenAction(?![A-Za-z])|/AA(?=[\s<\[])', b))
    if js and oa:
        add(r, 20, 'PDF runs JavaScript automatically when opened')
    elif js:
        add(r, 8, 'PDF contains JavaScript')
    if b'/Launch' in b:
        add(r, 25, 'PDF can launch programs (/Launch)')
    if b'/EmbeddedFile' in b and re.search(rb'\.(exe|scr|js|vbs|hta|bat|cmd|lnk|dll)\)', b, re.I):
        add(r, 25, 'PDF has an embedded program or script file')
    if b'/URI' in b and b'/OpenAction' in b and b'/URI' in b[:200000]:
        add(r, 4, 'PDF opens a web link automatically')


def _pdf_a85(d):
    import base64
    d = bytes(c for c in d if c not in b' \t\r\n\x00\x0c')
    end = d.find(b'~>')
    return base64.a85decode(d[:end] if end >= 0 else d)


def _pdf_runlength(d, cap):
    out, i, n = bytearray(), 0, len(d)
    while i < n and len(out) < cap:
        c = d[i]
        i += 1
        if c == 128:
            break
        if c < 128:
            out += d[i:i + c + 1]
            i += c + 1
        else:
            out += d[i:i + 1] * (257 - c)
            i += 1
    return bytes(out[:cap])


def _pdf_lzw(d, cap):
    """PDF's LZW (codes of 9 to 12 bits, most significant bit first, the code length growing one code early)."""
    table = [bytes([i]) for i in range(256)] + [b'', b'']
    out, bits, acc, nbits, prev = bytearray(), 9, 0, 0, b''
    for byte in d:
        acc = (acc << 8) | byte
        nbits += 8
        while nbits >= bits:
            code = (acc >> (nbits - bits)) & ((1 << bits) - 1)
            nbits -= bits
            acc &= (1 << nbits) - 1             # only the bits still to be used: it grew with the whole stream before
            if code == 256:
                table, bits, prev = table[:258], 9, b''
                continue
            if code == 257:
                return bytes(out[:cap])
            if code < len(table):
                entry = table[code]
            elif code == len(table) and prev:
                entry = prev + prev[:1]
            else:
                raise ValueError('bad LZW data')
            out += entry
            if len(out) >= cap:
                return bytes(out[:cap])
            if prev:
                table.append(prev + entry[:1])
            prev = entry
            if len(table) + 1 >= (1 << bits) and bits < 12:
                bits += 1
    return bytes(out[:cap])


_PDF_FILTER = re.compile(rb'/(FlateDecode|Fl|ASCIIHexDecode|AHx|ASCII85Decode|A85|LZWDecode|LZW|RunLengthDecode|RL|'
                         rb'Crypt|DCTDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode)(?![A-Za-z0-9])')


def _pdf_unpack(raw, head, cap):
    """The stream's bytes with the filters its dictionary names undone, in order. Raises if one cannot be undone."""
    import zlib
    m = re.search(rb'/Filter\s*(\[[^\]]*\]|/[A-Za-z0-9]+)', head)
    names = [x.decode() for x in _PDF_FILTER.findall(m.group(1))] if m else []
    if m and not names:
        raise ValueError('a filter Ellis does not know')
    if re.search(rb'/Predictor\s+(?!1\b)\d', head):
        raise ValueError('a predictor')
    d = raw
    for nm in names:
        if nm in ('FlateDecode', 'Fl'):
            d = zlib.decompressobj().decompress(d, cap)
        elif nm in ('ASCIIHexDecode', 'AHx'):
            h = re.sub(rb'[^0-9A-Fa-f]', b'', d.split(b'>')[0])
            d = bytes.fromhex((h + b'0' * (len(h) % 2)).decode())
        elif nm in ('ASCII85Decode', 'A85'):
            d = _pdf_a85(d)
        elif nm in ('LZWDecode', 'LZW'):
            d = _pdf_lzw(d, cap)
        elif nm in ('RunLengthDecode', 'RL'):
            d = _pdf_runlength(d, cap)
        else:
            raise ValueError('a filter Ellis does not undo')
    return d[:cap]


def _pdf_name(b):
    """A name may spell any of its letters as #xx: /Obj#53tm is /ObjStm."""
    return re.sub(rb'#([0-9a-fA-F]{2})', lambda m: bytes([int(m.group(1), 16)]), b) if b'#' in b else b


_OBJSTM = re.compile(rb'/' + b''.join(b'(?:%c|#%02x)' % (c, c) for c in b'ObjStm') + rb'(?![A-Za-z])', re.I)


def pdf_object_streams(b, limit=8 * MB, report=False):
    """The unpacked text of a PDF's compressed object streams (/ObjStm), where newer PDFs keep most of their objects -
    including the ones that say "run this script when opened". At most 3,000 streams and `limit` in all.
    Flate, ASCII hex, ASCII 85, LZW and run-length packing are undone, also one after another.
    report=True: returns (text, how many object streams were not, or not wholly, unpacked)."""
    out, total, unread, done, stop = [], 0, 0, set(), time.time() + 30
    for m in _OBJSTM.finditer(b):
        if _pdf_name(m.group(0)) != b'/ObjStm':     # the pattern ignores case for the sake of the hex digits
            continue
        if len(done) >= 3000 or total >= limit or time.time() > stop:
            unread += 1
            continue
        s = b.find(b'stream', m.end(), m.end() + 2000)
        back = b.rfind(b'obj', max(0, m.start() - 2000), m.start())
        if s < 0:                                   # /Type /ObjStm may come last in the dictionary
            s = b.find(b'stream', m.end(), m.end() + 4000)
        if s < 0 or back < 0:
            unread += 1
            continue
        if s in done:
            continue
        done.add(s)
        head = _pdf_name(b[back:s])
        s += 6
        s += 2 if b[s:s + 2] == b'\r\n' else 1 if b[s:s + 1] in (b'\n', b'\r') else 0
        e = b.find(b'endstream', s, s + 4 * MB)
        try:
            cap = limit - total
            d = _pdf_unpack(b[s:e if e > 0 else s + 4 * MB], head, cap)
        except Exception:
            unread += 1
            continue
        out.append(d)
        total += len(d)
        unread += len(d) >= cap                     # cut there: the rest was not read
    text = b'\n' + b'\n'.join(out) if out else b''
    return (text, unread) if report else text


def analyze_launcher_file(r, data, ext):
    """Small text files that make a Windows tool do something when double-clicked."""
    t = get_text(data, 4 * MB)
    if ext == 'msc':
        r['details']['type'] = 'management console file'
        if re.search(r'apds\.dll|transformnode|activexobject|wscript\.shell|javascript:\s{0,5}eval|<script', t):
            add(r, 35, 'management console file (.msc) that carries script: it opens like a settings window but '
                       'runs code')
        # the general script rules are not run here: Windows' own console files trip them by chance
    elif ext == 'rdp':
        r['details']['type'] = 'remote desktop connection file'
        m = re.search(r'^\s*drivestoredirect:s:(\S.*)$', t, re.M)
        if m and 'signature:s:' not in t:
            add(r, 15, 'remote desktop file that shares this PC\'s drives with the computer it connects to, and is '
                       'not signed - sent by email, a way to copy files off your PC')
        if re.search(r'^\s*(remoteapplicationprogram|alternate shell):s:\S', t, re.M) and m:
            add(r, 8, 'remote desktop file that also starts a program on connecting')
    elif ext == 'iqy':
        if re.search(r'https?://', t):
            add(r, 12, 'Excel web query: makes Excel fetch content from a website into a spreadsheet')
    elif ext == 'slk':
        if re.search(r'eexec\s*\(|=\s*(cmd|msexcel|powershell)\s*\|', t):
            add(r, 30, 'spreadsheet (.slk) that tells Excel to run a command')
        analyze_script_text(r, t)
    elif ext in ('application', 'appref-ms', 'jnlp'):
        if re.search(r'https?://', t):
            add(r, 10, 'installs or starts a program from a website when opened')
    elif ext == 'theme':
        if re.search(r'=\s*\\\\[^\\\s]{1,255}\\', t):
            add(r, 20, 'theme file that loads a file from a network share, which can send your Windows sign-in to '
                       'that computer')
    elif ext == 'diagcab':
        add(r, 8, 'troubleshooting pack: runs its own scripts when opened')


_VBA_START = re.compile(rb'\x01[\x00-\xff][\x30-\x3f\xb0-\xbf]\x00[Aa]ttribut')


def vba_decompress(b, start, limit=4 * MB):
    """The text of one compressed VBA container (MS-OVBA 2.4.1) that begins at b[start]. Office never stores macro
    source as plain text: repeated text becomes a pointer back to its first use, so a word such as Document_Open is
    not in the file as one run of letters. Stops quietly at the first chunk that is not valid."""
    out, p, n = bytearray(), start + 1, len(b)
    while p + 2 <= n and len(out) < limit:
        hdr = b[p] | b[p + 1] << 8
        if hdr >> 12 & 7 != 3:
            break
        end, p, cstart = min(p + (hdr & 0xFFF) + 3, n), p + 2, len(out)
        if not hdr & 0x8000:                                    # a chunk stored as it is
            out += b[p:min(p + 4096, end)]
            p = end
            continue
        while p < end:
            flag = b[p]
            p += 1
            for bit in range(8):
                if p >= end:
                    break
                if flag >> bit & 1:
                    if p + 2 > end:
                        return bytes(out)
                    tok = b[p] | b[p + 1] << 8
                    p += 2
                    d = len(out) - cstart
                    bc = max((d - 1).bit_length(), 4)
                    off, ln = (tok >> (16 - bc)) + 1, (tok & (0xFFFF >> bc)) + 3
                    if off > d:
                        return bytes(out)                       # points before the chunk: damaged
                    for _ in range(ln):
                        out.append(out[-off])
                else:
                    out.append(b[p])
                    p += 1
    return bytes(out)


def vba_source(b, limit=16 * MB):
    """All macro source found in an Office file's bytes, lower case. Every VBA module begins "Attribute VB_Name",
    which gives each compressed module a recognisable first few bytes."""
    out, total = [], 0
    for n, m in enumerate(_VBA_START.finditer(b)):
        if n >= 300 or total >= limit:
            break
        s = vba_decompress(b, m.start(), min(4 * MB, limit - total))
        out.append(s)
        total += len(s)
    return b'\n'.join(out).decode('latin1').lower()


_HIDDEN = _WIN_ARG + r'\s{1,20}["\']?(?:h[a-z]{0,20}|1)\b'
_PS_HIDDEN_ENC = (Near(r'powershell|pwsh', (300, 'line'), _HIDDEN, (200, 'line'), _ENC_ARG + r'\s{1,20}["\']?[a-z0-9+/=]{40}'),
                  Near(r'powershell|pwsh', (300, 'line'), _ENC_ARG + r'\s{1,20}["\']?[a-z0-9+/=]{40,20000}+["\']?', (200, 'line'), _HIDDEN))


def ps_hidden_encoded(t):
    """PowerShell started without a window and with an encoded command, on one line (a zero character ends one too)."""
    return rule_hit(_PS_HIDDEN_ENC, t.replace('\r', '\n').replace('\x00', '\n'))


def _parts_starting(b, mark):
    """Places in a compound file where a part of it can start (big parts on 512 bytes, small ones on 64) and does so
    with these bytes. Only those places are looked at, so a file full of the mark costs no extra time."""
    firsts = b[::64]
    i = firsts.find(mark[:1])
    while i >= 0:
        if b.startswith(mark, i * 64):
            yield i * 64
        i = firsts.find(mark[:1], i + 1)


def old_office_password(b):
    """Word, Excel or PowerPoint 97-2003 file that is encrypted with a password, or ''. Those keep their own mark: a bit
    in the first block of the Word text, a FILEPASS record right after the start of an Excel workbook, and another
    start value in PowerPoint's "Current User" part."""
    for p in _parts_starting(b, b'\xec\xa5'):
        if p + 12 <= len(b) and struct.unpack_from('<H', b, p + 2)[0] in (0xC0, 0xC1, 0xC2, 0xD9, 0x101, 0x10C, 0x112) \
                and b[p + 11] & 1:
            return 'Word'
    for p in itertools.islice(_parts_starting(b, b'\x09\x08\x10\x00\x00\x06\x05\x00'), 1000):
        for _ in range(8):                      # it comes before anything that is encrypted
            if p + 4 > len(b):
                break
            typ, ln = struct.unpack_from('<HH', b, p)
            if typ == 0x2F:
                return 'Excel'
            p += 4 + ln
    for p in _parts_starting(b, b'\x00\x00\xf6\x0f'):
        if b[p + 8:p + 16] == b'\x14\x00\x00\x00\xdf\xc4\xd1\xf3':
            return 'PowerPoint'
    return ''


def analyze_ole(r, data, name):
    b = bytes(data[:32 * MB])
    ext = ext_of(name)
    if ext in ('msi', 'msp'):
        r['details']['type'] = 'Windows installer package'
        if re.search(rb'(powershell|mshta|cmd\.exe /c|frombase64string)', b, re.I):
            add(r, 15, 'installer contains script command lines')
            low = b.lower()
            t = low.decode('latin1')
            if b'p\x00o\x00w\x00e\x00r\x00s\x00h\x00e\x00l\x00l' in low:
                t += '\n' + low.replace(b'\x00', b'').decode('latin1')
            if ps_hidden_encoded(t):
                add(r, 25, 'installer runs PowerShell hidden with an encoded command, so what it does cannot be read')
        return
    if 'EncryptedPackage'.encode('utf-16-le') in b and 'EncryptionInfo'.encode('utf-16-le') in b:
        r['details']['type'] = 'password-protected Office document'
        incomplete(r, 'password-protected Office document: everything in it is encrypted, so it could not be checked '
                      '(a password sent along with a document is a common way to get past scanners)')
        # no return: these two words can also just be written into a document that is not encrypted at all
    elif old := old_office_password(b):
        r['details']['type'] = f'password-protected {old} document (97-2003 format)'
        incomplete(r, 'password-protected Office document: its text is encrypted, so not all of it could be checked '
                      '(a password sent along with a document is a common way to get past scanners)')
    vba = u16_variant(b'_VBA_PROJECT') in b or b'_VBA_PROJECT' in b or u16_variant(b'VBA') in b
    if vba:
        add(r, 18, 'Office document with macros')
        src = vba_source(b)
        low = b.lower() + b'\n' + src.encode('latin1')
        if src:
            r['details']['macro code'] = f'{human(len(src))} read'
            analyze_script_text(r, src, 'macro: ')
        auto = [x for x in (b'autoopen', b'auto_open', b'document_open', b'workbook_open', b'autoexec', b'auto_close')
                if x in low]
        act = [x for x in (b'shell', b'createobject', b'urldownloadtofile', b'powershell', b'wscript', b'xmlhttp',
                           b'adodb.stream', b'callbyname', b'environ') if x in low]
        if auto and act:
            add(r, 30, f'macro runs by itself when opened and can launch programs or download ({", ".join(a.decode() for a in act[:3])})')
    if b'Excel 4.0' in b or b'\x85\x00' in b[:4096] and b'Macro' in b:
        add(r, 10, 'may contain old Excel 4.0 (XLM) macros')
    if u16_variant(b'Ole10Native') in b and re.search(rb'\.(exe|scr|js|vbs|hta|bat|cmd|lnk)\x00', b, re.I):
        add(r, 25, 'document has an embedded program or script')


def analyze_onenote(r, data):
    b = bytes(data[:64 * MB])
    if b'This program cannot be run' in b or re.search(rb'\.(hta|bat|cmd|vbs|vbe|js|wsf|exe|ps1|lnk|scr)\x00', b, re.I) \
            or re.search(u16_variant(b'.hta') + b'|' + u16_variant(b'.bat') + b'|' + u16_variant(b'.vbs') + b'|' +
                         u16_variant(b'.exe') + b'|' + u16_variant(b'.lnk'), b):
        add(r, 35, 'OneNote file with an embedded program/script hidden behind a fake "click to view" button')


def analyze_chm(r, data):
    add(r, 12, 'compiled help file (.chm) - can run scripts, rarely sent by legitimate sources')
    low = bytes(data[:16 * MB]).lower()
    if re.search(rb'(shortcut|adodb|wscript\.shell|powershell|mshta|cmd\.exe|x-oleobject)', low):
        add(r, 25, 'help file contains commands that launch programs')


# ----------------------------------------------------------------------------- archives and bombs
JAR_RULES = [
    (35, 'Java/Minecraft mod contains a Discord webhook or Telegram bot address (stealers use these to send out stolen logins)',
     [b'discord.com/api/webhooks', b'discordapp.com/api/webhooks', b'api.telegram.org/bot'], 1, False),
    (60, 'matches the Fractureiser Minecraft malware', [b'85.217.144.130', b'files.skyrage.de', b'107.189.3.101',
                                                        b'dev/neko/nekoclient', b'dev/neko/nekoinjector'], 1, True),
    (20, 'mod reads Minecraft / launcher / Discord / browser login data',
     [b'launcher_accounts', b'microsoft_accounts', b'lunarclient', b'feather/accounts', b'.feather', b'login data',
      b'leveldb', b'local storage', b'essential/microsoft_accounts.json', b'tlauncher_profiles', b'prismlauncher/accounts'], 2, False),
    (15, 'mod downloads and loads extra code while running', [b'java/net/urlclassloader', b'defineclass'], 2, False),
    (12, 'mod runs Windows commands', [b'java/lang/processbuilder', b'powershell', b'cmd.exe', b'reg add'], 2, False),
]


def check_jar_classes(r, zf, infos, ctx):
    wanted = {x for _, _, needles, _, _ in JAR_RULES for x in needles} | {b'accesstoken', b'discord.com/api/webhooks',
                                                                         b'http', b'session', b'post'}
    b, n = set(), 0                     # the needles seen in any class, not the classes themselves (memory)
    for zi in infos:
        nm = zi.filename.lower()
        if zi.file_size:
            nm = nm.rstrip('/')                 # Java loads a class stored under a folder's name ("a.class/") as well
        if not (nm.endswith('.class') or nm.endswith('.json') or nm.endswith('.txt') or nm.endswith('.properties')):
            continue
        if zi.flag_bits & 1:
            continue
        n += 1
        if n > 20000 or ctx_expired(ctx):
            incomplete(r, 'not every class in this Java archive was read (time/size limit)')
            break
        try:
            with zf.open(zi) as fh:
                fh._expected_crc = None         # Java loads a class whose checksum is wrong, so it is read all the same
                c = fh.read(4 * MB)
            ctx['budget'] -= len(c)
            if zi.file_size > len(c) and nm.endswith('.class'):
                incomplete(r, 'a very large class in this Java archive was only partly read')
            c = c.lower()
            b.update(x for x in wanted if x in c)
        except Exception as e:
            if nm.endswith('.class'):
                incomplete(r, f'classes in this Java archive could not be read ({e.__class__.__name__})')
    for pts, text, needles, need, hard in JAR_RULES:
        hits = [x.decode() for x in needles if x in b]
        if len(hits) >= need:
            if hard:
                r['known_malware'] = True
            add(r, pts, f'{text} ({", ".join(hits[:3])})', hard)
    if b'accesstoken' in b and (b'discord.com/api/webhooks' in b or b'http' in b and b'session' in b and b'post' in b):
        add(r, 15, 'mod handles your Minecraft session token and sends web requests')
    # nested jars (jar-in-jar is normal for Forge/Fabric, but executables are not)
    for zi in infos:
        if ext_of(zi.filename) in EXEC | {'ps1', 'bat', 'cmd', 'vbs'}:
            add(r, 25, f'Java/Minecraft archive carries a Windows program/script ({zi.filename})')
            break


def remote_relationship(t):
    """Whether a (lower-case) .rels text has a template, object or frame relationship that points off this PC: a web
    address or a network share. "http" somewhere in the file is not enough (every relationship type is itself an
    http://schemas... name), and a template on a local drive is normal. Quotes, spaces round "=" and &#104;-style
    character references are all read the way Office reads them."""
    import html
    for m in re.finditer(r'<relationship\b[^>]{0,4000}>', t):
        el = html.unescape(m.group(0))
        at = {k: (a or b).strip() for k, a, b in re.findall(r'\b(type|target|targetmode)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', el)}
        if at.get('targetmode') != 'external' or not re.search(r'/(attachedtemplate|oleobject|frame)$', at.get('type', '')):
            continue
        tg = at.get('target', '').replace('\\', '/')
        if re.match(r'(https?|ftp):', tg) or tg.startswith('//') or re.match(r'file:/{2}[^/]', tg) or re.match(r'file:/{4}', tg):
            return True
    return False


def zip_entry_count(src):
    """(entries, central-directory bytes) from the end record, read before zipfile parses the whole directory."""
    try:
        src.seek(0, 2)
        size = src.tell()
        tail = min(size, 65536 + 22 + 20)
        src.seek(size - tail)
        buf = src.read(tail)
        i = _eocd_at(buf)
        if i < 0:
            return 0, 0
        n, cd = struct.unpack_from('<HI', buf, i + 10)
        if (n == 0xFFFF or cd == 0xFFFFFFFF) and i >= 20 and buf[i - 20:i - 16] == b'PK\x06\x07':
            off = struct.unpack_from('<Q', buf, i - 12)[0]
            if off + 56 <= size:
                src.seek(off)
                z = src.read(56)
                if z[:4] == b'PK\x06\x06':
                    n, cd = struct.unpack_from('<QQ', z, 32)
        return n, cd
    except (OSError, struct.error):
        return 0, 0
    finally:
        try:
            src.seek(0)
        except OSError:
            pass


def _eocd_at(buf):
    """Offset of the real end-of-zip record in the last bytes of a file: the last one whose comment ends exactly
    at the end of the file (a copy hidden inside the comment does not), else the last one seen, else -1."""
    i, last = len(buf), -1
    while True:
        i = buf.rfind(b'PK\x05\x06', 0, i)
        if i < 0:
            return last
        if len(buf) - i < 22:
            continue
        if last < 0:
            last = i
        if i + 22 + struct.unpack_from('<H', buf, i + 20)[0] == len(buf):
            return i


def zip_fake_end(src):
    # True when a fake end-of-zip record sits after the real one (inside the comment). Python's zipfile and some
    # scanners read the fake one and see an empty archive, while other tools open the real contents.
    try:
        src.seek(0, 2)
        size = src.tell()
        tail = min(size, 65536 + 22 + 20)
        src.seek(size - tail)
        buf = src.read(tail)
        real, last = _eocd_at(buf), buf.rfind(b'PK\x05\x06')
        return 0 <= real < last
    except OSError:
        return False
    finally:
        try:
            src.seek(0)
        except OSError:
            pass


def analyze_zip(r, src, name, ctx, depth):
    if zip_fake_end(src):
        add(r, 45, 'zip hides a second, fake "end of archive" marker so some scanners see it as empty', True)
    n, cd = zip_entry_count(src)
    if n > 20000 or cd > 16 * MB:
        bomb(r, f'{n:,} entries (designed to exhaust programs that list or extract it)' if n > 20000 else
             f'{human(cd)} file list (designed to exhaust programs that list or extract it)')
        return
    try:
        zf = zipfile.ZipFile(src)
        infos = zf.infolist()
    except Exception as e:
        add(r, 10, f'damaged or unusual archive ({e.__class__.__name__}) - antivirus may not see inside')
        _incomplete(r, 'the archive could not be opened, so its contents were not checked')
        return
    ext = ext_of(name)
    n = len(infos)
    tc = sum(i.compress_size for i in infos)
    tu = sum(i.file_size for i in infos)
    r['details']['archive'] = f'{n:,} entries, {human(tc)} packed -> {human(tu)} unpacked'
    if n > 20000:
        bomb(r, f'{n:,} entries (designed to exhaust programs that list or extract it)')
    if tu > 2 * GB and tu > 200 * max(tc, 1):
        bomb(r, f'claims to unpack to {human(tu)} from only {human(tc)} ({tu // max(tc, 1):,}x)')
    # overlapping entries = non-recursive "Fifield" zip bomb
    spans, bad = [], 0
    for zi in infos[:60000]:
        try:
            src.seek(zi.header_offset)
            h = src.read(30)
            if len(h) < 30 or h[:4] != b'PK\x03\x04':
                bad += 1
                continue
            nl, el = struct.unpack('<HH', h[26:30])
            spans.append((zi.header_offset, zi.header_offset + 30 + nl + el + zi.compress_size))
        except Exception:
            bad += 1
    spans.sort()
    overl = sum(1 for a, b in zip(spans, spans[1:]) if b[0] < a[1])
    if overl:
        bomb(r, f'{overl:,} entries overlap and reuse the same data (non-recursive zip bomb technique)')
    if bad:
        add(r, 10, f'{bad} entries point to invalid data (malformed on purpose?)')
    names_low = [(zi.filename.rstrip('/') if zi.file_size else zi.filename).lower() for zi in infos]
    if any(x.endswith('vbaproject.bin') for x in names_low):
        add(r, 18, 'Office document with macros')
    if ext in OFFICE or 'word/document.xml' in names_low or 'xl/workbook.xml' in names_low:
        for zi in infos:
            if zi.filename.lower().endswith('.rels'):
                if ctx_expired(ctx) or zi.file_size > 8 * MB:
                    incomplete(r, 'not every relationship file in this document was read (time/size limit)')
                    break
                try:
                    with zf.open(zi) as fh:
                        t = fh.read(8 * MB).decode('utf-8', 'replace').lower()
                except Exception:
                    continue
                ctx['budget'] -= len(t)
                if remote_relationship(t):
                    add(r, 30, 'Office document loads a remote template/object from the internet when opened')
                    break
    if ext == 'jar' or any(x.endswith('.class') for x in names_low[:400]) or 'meta-inf/mods.toml' in names_low \
            or 'fabric.mod.json' in names_low:
        r['details']['type'] = 'Java archive / Minecraft mod'
        check_jar_classes(r, zf, infos, ctx)
    if ext in ('msix', 'appx', 'msixbundle', 'appxbundle') and not any('appxsignature.p7x' in x for x in names_low):
        add(r, 20, 'app package without a signature')
    # 1. the central directory only (nothing decompressed): traversal, names, passwords, padding, what to open
    enc, enc_exec, members, todo, rest = 0, 0, [], [], []
    dangerous_names = []
    if n > 60000:
        incomplete(r, f'only the first 60,000 of {n:,} entries were checked')
    for zi in infos[:60000]:
        mname = zi.filename.rstrip('/') if zi.file_size else zi.filename       # a "folder" with contents is a file
        mext = ext_of(mname)
        parts = mname.replace('\\', '/').split('/')
        if '..' in parts or mname.startswith(('/', '\\')) or re.match(r'^[a-zA-Z]:', mname):
            add(r, 20, f'entry "{mname[:60]}" would be written outside the extraction folder (path traversal)')
        if zi.is_dir() and not zi.file_size:
            continue
        name_checks(r, mname, 'inside archive: ')
        if zi.flag_bits & 1:
            enc += 1
            if mext in DANGEROUS:
                enc_exec += 1
            continue
        ratio = zi.file_size / max(zi.compress_size, 1)
        if mext in EXEC and zi.file_size > 100 * MB and ratio > 20:
            add(r, 40, f'"{mname[:60]}" is a program inflated to {human(zi.file_size)} with padding - '
                       f'a common info-stealer trick to slip past antivirus size limits')
        elif zi.file_size > 100 * MB and ratio > 1000:
            bomb(r, f'"{mname[:60]}" expands {ratio:,.0f}x to {human(zi.file_size)}')
            continue
        if mext in DANGEROUS:
            dangerous_names.append(mname)
        if ext == 'jar' and mext == 'class':
            continue
        if not (mext in INTERESTING_EXT or zi.file_size <= 2 * MB):
            rest.append(zi)
            continue
        if mext in ARCHIVE and depth >= MAX_NEST:
            bomb(r, f'archives nested more than {MAX_NEST} levels deep')
            continue
        todo.append(zi)
    # 2. open the members, programs and scripts first, so a pile of harmless files cannot use up the limits. Of the
    # large files with a harmless name only the first bytes are read: a program among them is opened as one.
    unopened, really = [], set()
    for k, zi in enumerate(rest):
        if k >= PEEK_MAX or ctx_expired(ctx):
            incomplete(r, f'{len(rest) - k:,} large files inside were not looked at (limit)')
            break
        try:
            with zf.open(zi) as fh:
                if is_program_start(fh.read(20)):
                    really.add(zi.filename)
                    todo.append(zi)
        except Exception as e:
            unopened.append((zi.filename, e.__class__.__name__))
    todo.sort(key=lambda zi: (ext_of(zi.filename) not in DANGEROUS and zi.filename not in really,
                              ext_of(zi.filename) not in INTERESTING_EXT))
    for k, zi in enumerate(todo):
        if k >= 400 or ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k:,} of {len(todo):,} files inside were not opened ' + ('(limit of 400)' if k >= 400 else '(time/size limit)'))
            break
        mname = zi.filename.rstrip('/')
        try:
            with zf.open(zi) as fh:
                data = fh.read(min(zi.file_size, 64 * MB) + 1)
        except Exception as e:
            if 'overlap' in str(e).lower():
                bomb(r, 'entries overlap (detected while reading)')
            else:
                unopened.append((mname, e.__class__.__name__))
            continue
        ctx['budget'] -= len(data)
        if zi.file_size < 64 * MB and len(data) > zi.file_size:
            bomb(r, f'"{mname[:60]}" unpacks to more than its declared size (lies about its contents)')
            continue
        sub = new_result(r['path'] + '!' + mname, zi.file_size)
        sub['name'] = os.path.basename(mname)
        listed_hash(sub, data)
        try:
            analyze_blob(sub, mname, data, ctx, depth + 1, size=zi.file_size)
        except Exception as e:
            sub['error'] = str(e)[:100]
        finalize(sub)
        members.append(sub)
    if unopened:
        # Said once, however many files it covers: "not checked" is a gap to report, not evidence that adds up. A
        # pack of pictures in a packing Ellis cannot undo is not a risk; programs nobody could check are.
        mname, err = unopened[0]
        incomplete(r, f'could not open "{mname[:60]}" inside ({err})'
                      + (f' and {len(unopened) - 1:,} more' if len(unopened) > 1 else ''))
        progs = sum(1 for n, _ in unopened if ext_of(n) in DANGEROUS)
        if progs:
            add(r, 20, f'holds {progs} program/script file(s) packed in a way Ellis cannot unpack, so they were not checked')
    if enc_exec:
        add(r, 30, f'password-protected archive hiding {enc_exec} program/script file(s) - antivirus cannot look inside')
    elif enc:
        add(r, 6, 'password-protected archive (contents cannot be checked)')
    if enc:
        r['incomplete'] = True                  # never "No threats found" for files nobody could read
    if dangerous_names:
        add(r, 5, f'contains {len(dangerous_names)} program/script file(s), e.g. {dangerous_names[0][:60]}')
    if len(dangerous_names) == 1 and len(infos) <= 3 and ext == 'zip':
        add(r, 6, 'zip holding just one program - the typical way fake downloads are delivered')
    merge_members(r, members)


def merge_members(r, members, app=False):
    members.sort(key=lambda m: -m['score'])
    r['members'] = [{'name': m['path'].split('!', 1)[-1], 'score': m['score'], 'level': m['level'],
                     'verdict': m['verdict'], 'why': [t for p, t, h in sorted(m['reasons'], key=lambda x: -x[0])[:4] if p > 0]}
                    for m in members[:50]]
    # A program inside an archive cannot have its signature checked, so a real company's DLL looks like any other.
    # Its soft "could do X" signals (imports, packing) add at most 19 points in total - MEDIUM at most. Hard
    # evidence (a disguised program, known malware, a bomb, a rule match) still counts in full.
    # app: the same for the scripts packed in an Electron app, unless one rates High by itself. Three install scripts
    # of a well-known test tool made VS Code's own archive Medium.
    soft_left = 19
    for m in members[:3]:
        if m['score'] >= 20:
            why = next((t for p, t, h in sorted(m['reasons'], key=lambda x: -x[0]) if p > 0), '')
            pts = m['score'] * 0.9
            if (m.get('kind') == 'pe' or app and m['score'] < 45) and not (m['known_malware'] or m['bomb'] or any(h for p, t, h in m['reasons'] if p > 0)):
                pts = min(pts, soft_left)
                soft_left -= pts
            if pts > 0:
                add(r, pts, f'contains "{m["path"].split("!", 1)[-1][:60]}" ({m["level"]}): {why}',
                    hard=m['known_malware'] or m['bomb'])
        if m['known_malware']:
            r['known_malware'] = True
        if m['bomb']:
            r['bomb'] = True
    gaps = [m for m in members if m.get('incomplete') or m.get('error')]
    if gaps:
        incomplete(r, f'could not check all of "{gaps[0]["path"].split("!", 1)[-1][:60]}"'
                      + (f' and {len(gaps) - 1} more' if len(gaps) > 1 else ''))


XZ_MEMLIMIT = 256 * MB          # an .xz file can ask for gigabytes of dictionary; refuse more than this


def _xz_chunks(src, size=4 * MB):
    """Unpacks .xz/.lzma data from a file object in pieces of at most `size`, with a memory limit (lzma.LZMAFile has
    none). Handles several streams one after the other, like LZMAFile."""
    d = lzma.LZMADecompressor(memlimit=XZ_MEMLIMIT)
    while True:
        if d.eof:
            rest = d.unused_data
            if not rest:
                rest = src.read(64 * 1024)
                if not rest:
                    return
            d = lzma.LZMADecompressor(memlimit=XZ_MEMLIMIT)
            raw = rest
        elif d.needs_input:
            raw = src.read(64 * 1024)
            if not raw:
                if not d.eof:
                    raise EOFError('compressed data ends early')
                return
        else:
            raw = b''
        out = d.decompress(raw, max_length=size)
        if out:
            yield out


def _stream_chunks(kind, src):
    if kind == 'xz':
        yield from _xz_chunks(src)
        return
    with {'gz': gzip.GzipFile, 'bz2': bz2.BZ2File}[kind](fileobj=src) as fh:
        while True:
            c = fh.read(4 * MB)
            if not c:
                return
            yield c


def analyze_stream(r, data, kind, name, ctx, depth, path=None):
    csize = len(data)
    total, head, stopped = 0, bytearray(), False
    src = open_shared(path) if path else io.BytesIO(bytes(data))
    try:
        with src:
            for c in _stream_chunks(kind, src):
                if len(head) < 64 * MB:
                    head += c[:64 * MB - len(head)]
                total += len(c)
                ctx['budget'] -= len(c)
                if total > 1 * GB or ctx_expired(ctx):
                    stopped = True
                    break
    except lzma.LZMAError as e:
        if 'memory' in str(e).lower():
            incomplete(r, f'needs more than {human(XZ_MEMLIMIT)} of memory to unpack, so it was not opened')
        else:
            add(r, 8, f'compressed data is damaged ({e.__class__.__name__})')
    except Exception as e:
        add(r, 8, f'compressed data is damaged ({e.__class__.__name__})')
    if stopped:
        incomplete(r, f'only the first {human(total)} was unpacked (time/size limit)')
    ratio = total / max(csize, 1)
    r['details']['archive'] = f'{human(csize)} packed -> {"more than " if stopped else ""}{human(total)}'
    if (stopped and ratio > 100) or (total > 500 * MB and ratio > 300):
        bomb(r, f'{kind} data expands {ratio:,.0f}x ({human(csize)} -> {"over " if stopped else ""}{human(total)})')
    inner = re.sub(r'\.(gz|tgz|bz2|xz|txz)$', '', name, flags=re.I)
    if tar_header(head):
        analyze_tar(r, io.BytesIO(bytes(head)), ctx, depth, partial=stopped or total > len(head))
    elif head:
        sub = new_result(r['path'] + '!' + os.path.basename(inner), total)
        analyze_blob(sub, inner, bytes(head), ctx, depth + 1, size=total)
        finalize(sub)
        merge_members(r, [sub])


def analyze_tar(r, fobj, ctx, depth, partial=False):
    members, declared, n, skipped = [], 0, 0, 0
    if partial:
        incomplete(r, 'only the start of this tar archive was checked')
    try:
        with tarfile.open(fileobj=fobj, mode='r:') as tf:
            for ti in tf:
                n += 1
                if n > 50000 or ctx_expired(ctx):
                    incomplete(r, f'stopped after {n - 1:,} entries (time/size limit)')
                    break
                declared += ti.size
                name_checks(r, ti.name, 'inside archive: ')
                if '..' in ti.name.split('/') or ti.name.startswith('/'):
                    add(r, 20, f'entry "{ti.name[:60]}" would be written outside the extraction folder')
                if ti.issym() or ti.islnk():
                    if ti.linkname.startswith('/') or '..' in ti.linkname:
                        add(r, 15, 'contains links pointing outside the extraction folder')
                f, head, named = None, b'', ext_of(ti.name) in INTERESTING_EXT
                if ti.isfile() and not named and ti.size >= 64:
                    f = tf.extractfile(ti)              # a harmless name: opened only if it starts like a program
                    head = f.read(20) if f else b''
                    named = is_program_start(head)
                if ti.isfile() and named:
                    if len(members) >= 200:
                        skipped += 1
                        continue
                    f = f or tf.extractfile(ti)
                    if f:
                        data = head + f.read(64 * MB - len(head))
                        ctx['budget'] -= len(data)
                        sub = new_result(r['path'] + '!' + ti.name, ti.size)
                        analyze_blob(sub, ti.name, data, ctx, depth + 1, size=ti.size)
                        finalize(sub)
                        members.append(sub)
            else:
                # tarfile stops without an error at a damaged block; other unpackers skip it and carry on, so
                # whatever follows was not checked.
                if not partial:
                    fobj.seek(tf.offset)
                    if fobj.read(1 * MB).strip(b'\0'):
                        incomplete(r, 'the tar archive has more data after a damaged block, which was not checked')
    except Exception as e:
        if not partial:
            add(r, 6, f'tar archive is damaged ({e.__class__.__name__})')
            _incomplete(r, 'the tar archive is damaged, so not all of it was checked')
    if skipped:
        incomplete(r, f'{skipped:,} more programs or scripts inside were not opened (limit of 200)')
    if declared > 20 * GB:
        bomb(r, f'tar archive declares {human(declared)} of contents')
    r['details']['entries'] = f'{n:,}'
    merge_members(r, members)


# Windows' own tar.exe is bsdtar (libarchive). On macOS /usr/bin/tar is bsdtar too; on Linux it is installed as
# bsdtar (package libarchive-tools), and GNU tar can't read 7z, RAR or CAB, so it is not used.
TAR_EXE = V.sys_exe('tar.exe') if IS_WINDOWS else (shutil.which('bsdtar') or
                                                     ('/usr/bin/tar' if sys.platform == 'darwin' else ''))


def _incomplete(r, text):
    """Part of the file could not be checked: never remember it as clean (the reason with points is added by the
    caller, so this only sets the flag that incomplete() sets)."""
    r['incomplete'] = True
    r['details']['not checked'] = text


class _Capped(io.RawIOBase):
    """Reads at most `left` bytes from a pipe, then reports end-of-file."""
    def __init__(self, f, left):
        self.f, self.left, self.hit = f, left, False

    def readable(self):
        return True

    def readinto(self, b):
        if self.left <= 0:
            self.hit = True
            return 0
        n = self.f.readinto(memoryview(b)[:min(len(b), self.left)]) or 0
        self.left -= n
        return n


# ----------------------------------------------------------------------------- inside installers
SFX_SIGS = ((b"7z\xbc\xaf'\x1c", '7z'), (b'Rar!\x1a\x07', 'rar'), (b'MSCF\x00\x00\x00\x00', 'cab'))


def dotnet_resources(m, dirs, secs):
    """(file offset, size) of a .NET program's built-in files (its managed resources), or None. They are named by the
    CLR header, which data directory 14 points to: cb, versions, MetaData, Flags, EntryPoint, then Resources."""
    def off(rva):
        for nm, vs, va, rs, rp, ch in secs:
            if va <= rva < va + max(vs, rs):
                return rp + rva - va
        return None
    try:
        cor = off(dirs[14][0])
        if cor is None or cor + 32 > len(m):
            return None
        rva, size = struct.unpack_from('<II', m, cor + 24)
        at = off(rva) if rva and size else None
        if at is None or at + size > len(m):
            return None
        return at, size
    except (struct.error, IndexError):
        return None


def pe_image_end(m):
    """Where a program's own sections end (anything after is appended data), or 0."""
    try:
        e = struct.unpack_from('<I', m, 0x3c)[0]
        if bytes(m[e:e + 4]) != b'PE\x00\x00':
            return 0
        nsec, optsz = struct.unpack_from('<H', m, e + 6)[0], struct.unpack_from('<H', m, e + 20)[0]
        end = 0
        for i in range(min(nsec, 96)):
            o = e + 24 + optsz + 40 * i
            raw_size, raw_ptr = struct.unpack_from('<II', m, o + 16)
            end = max(end, raw_ptr + raw_size)
        return end
    except struct.error:
        return 0


DOTNET_BUNDLE_SIG = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')
RUNTIME_HOST_NAMES = ('mscordaccore.dll', 'singlefilehost.exe', 'apphost.exe', 'dotnet.exe')
# what the .NET runtime built into a single-file app always carries: not evidence about the app
RUNTIME_NORMAL = {'can write code into other running programs (process injection)', 'can record keystrokes',
                  'can take screenshots and read the clipboard'}


# what the browser engine in every Chromium and Electron program needs for its own work: its sandbox starts the
# program's other processes and writes into them, it keeps the cookies' key with Windows (DPAPI), and it notices
# debuggers for its crash reports. The same in every such program, so it says little about the app.
ENGINE_NORMAL = {'can write code into other running programs (process injection)',
                 'can decrypt passwords Windows has saved (DPAPI)',
                 'checks whether it is being watched by analysis tools'}


DOTNET_HOST_MIN = 6 * MB                        # the real ones are 8 to 10 MB: they hold the whole .NET runtime


def dotnet_empty_host(m, end_img, size):
    """True for Microsoft's .NET single-file host before an app is put into it (singlefilehost.exe in the .NET SDK,
    which Microsoft does not sign): the marker is there, the place for the app's position is still zero, and nothing
    follows the program. The marker is 32 bytes that anyone can copy, so the size has to fit too."""
    if not end_img or size != end_img or size < DOTNET_HOST_MIN:
        return False
    i = m.find(DOTNET_BUNDLE_SIG, 0, end_img)
    return i >= 8 and bytes(m[i - 8:i]) == bytes(8)


def export_names(m, rva, rva2off, cstr, limit=8000):
    """The names of the functions a program offers to others, at most `limit`."""
    out = []
    try:
        at = rva2off(rva) if rva else None
        if at is None:
            return out
        n, table = struct.unpack_from('<I', m, at + 24)[0], rva2off(struct.unpack_from('<I', m, at + 32)[0])
        if table is None:
            return out
        for i in range(min(n, limit)):
            o = rva2off(struct.unpack_from('<I', m, table + 4 * i)[0])
            if o is not None:
                out.append(cstr(o, 400))
    except struct.error:
        pass
    return out


ELECTRON_MIN, CHROMIUM_MIN = 60 * MB, 150 * MB


def chromium_engine(names, size):
    """'Electron' or 'Chromium' when a program has that browser engine built in, else ''. Judged by what the engine
    itself looks like, never by a file, folder or company name. An Electron program offers its whole JavaScript engine
    and Node to add-ons: thousands of functions. A Chromium program offers the two its sandbox needs; anyone could
    add two names, so there the size has to fit as well (the engine alone is over 200 MB)."""
    if size >= ELECTRON_MIN and sum(b'@v8@@' in n for n in names) >= 1000 and \
            sum(n.startswith((b'napi_', b'node_', b'uv_')) for n in names) >= 200:
        return 'Electron'
    if size >= CHROMIUM_MIN and {b'GetHandleVerifier', b'IsSandboxedProcess'} <= set(names):
        return 'Chromium'
    return ''


def dotnet_bundle(m, end_img):
    """The files of a .NET single-file app ([(name, offset, size, compressed_size, type)]), or None. The program part
    is Microsoft's .NET host (with the runtime built in) and the app's own files follow it. Valid only if the
    manifest is consistent: every file lies after the host and inside this file."""
    if not end_img:
        return None
    try:
        i = m.find(DOTNET_BUNDLE_SIG, 0, end_img)
        if i < 8:
            return None
        hdr = struct.unpack_from('<q', m, i - 8)[0]
        if not end_img <= hdr < len(m) - 12:
            return None
        major, minor, n = struct.unpack_from('<IIi', m, hdr)
        if not (1 <= major <= 9 and 0 < n <= 65536):
            return None

        def rstr(o):
            ln, sh = 0, 0
            while True:
                c = m[o]
                o += 1
                ln |= (c & 0x7f) << sh
                sh += 7
                if c < 0x80 or sh > 28:
                    break
            if ln > 4096:
                raise ValueError('name too long')
            return bytes(m[o:o + ln]).decode('utf-8', 'replace'), o + ln
        _, o = rstr(hdr + 12)
        if major >= 2:
            o += 8 * 4 + 8
        out = []
        for _ in range(n):
            off, sz = struct.unpack_from('<qq', m, o)
            csz = struct.unpack_from('<q', m, o + 16)[0] if major >= 6 else 0
            o += 24 if major >= 6 else 16
            typ = m[o]
            name, o = rstr(o + 1)
            stored = csz or sz
            if off < end_img or sz < 0 or csz < 0 or off + stored > hdr:
                return None
            out.append((name, off, sz, csz, typ))
        return out
    except (struct.error, IndexError, ValueError):
        return None


def ole_big_streams(b, limit=8, starts=b'', missed=None):
    """The contents of the larger streams (4 KB and up) in a Compound File (.msi, old Office), up to `limit` of them;
    only those that begin with `starts`. missed: a list that gets the size of every such stream that was not read.
    A minimal reader: it follows the sector chains, so a stream split across the file is read whole. A chain that
    comes back to a sector it already had is damaged and ends there, and all streams together are never longer than
    the file, so entries that share their sectors cannot fill the memory."""
    out, total = [], 0
    try:
        if b[:8] != b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            return out
        ssz = 1 << struct.unpack_from('<H', b, 30)[0]
        if ssz not in (512, 4096):
            return out
        n_fat, dir_start = struct.unpack_from('<I', b, 44)[0], struct.unpack_from('<I', b, 48)[0]
        cutoff = struct.unpack_from('<I', b, 56)[0]
        difat_start, n_difat = struct.unpack_from('<I', b, 68)[0], struct.unpack_from('<I', b, 72)[0]
        sec = lambda i: 512 + i * ssz if ssz == 512 else ssz * (i + 1)
        fat_secs = [x for x in struct.unpack_from('<109I', b, 76) if x < 0xFFFFFFFA]
        n_sec = len(b) // ssz + 1                             # sectors this file can have
        d, been = difat_start, set()
        while d < 0xFFFFFFFA and d not in been and len(been) < n_difat:
            vals = struct.unpack_from(f'<{ssz // 4}I', b, sec(d))
            fat_secs += [x for x in vals[:-1] if x < 0xFFFFFFFA]
            been.add(d)
            d = vals[-1]
        fat = []
        for f in fat_secs[:max(n_fat, 0) or len(fat_secs)]:
            if len(fat) >= n_sec:
                break
            fat += struct.unpack_from(f'<{ssz // 4}I', b, sec(f))

        def chain(start, size_cap):
            data, cur, been = [], start, set()
            while cur < 0xFFFFFFFA and cur < len(fat) and cur not in been:
                data.append(bytes(b[sec(cur):sec(cur) + ssz]))
                been.add(cur)
                if len(been) * ssz >= size_cap:
                    break
                cur = fat[cur]
            return b''.join(data)[:size_cap]
        dirdata = chain(dir_start, 64 * MB)
        for i in range(0, len(dirdata) - 127, 128):
            ent = dirdata[i:i + 128]
            if ent[66] != 2:                                  # streams only
                continue
            start, size = struct.unpack_from('<I', ent, 116)[0], struct.unpack_from('<Q', ent, 120)[0]
            if size < max(cutoff, 4096) or start >= len(fat) or bytes(b[sec(start):sec(start) + len(starts)]) != starts:
                continue
            if len(out) >= limit or size > 512 * MB or total > len(b):
                if missed is None:
                    break
                missed.append(size)
                continue
            out.append(chain(start, size))
            total += len(out[-1])
    except (struct.error, IndexError):
        pass
    return out


def _scan_carved(r, blob, kind, label, ctx, depth):
    """Scans an archive found inside another file (a self-extractor's payload, an installer's cabinet) with tar.exe,
    from a temporary copy that is deleted straight after. Returns the finished sub-result, or None."""
    if depth >= MAX_NEST or not TAR_EXE or not os.path.isfile(TAR_EXE) or ctx_expired(ctx):
        return None
    d = tempfile.mkdtemp(prefix='unpack-', dir=APP_DIR)
    try:
        tmp = os.path.join(d, 'payload.' + kind)
        with open(tmp, 'wb') as f:
            f.write(blob)
        sub = new_result(r['path'] + '!' + label, len(blob))
        sub['name'] = label
        sub['kind'] = kind
        analyze_libarchive(sub, tmp, kind, ctx, depth + 1)
        finalize(sub)
        return sub
    finally:
        shutil.rmtree(d, ignore_errors=True)


def dotnet_bundle_members(r, data, files, ctx, depth):
    """Checks the files packed in a .NET single-file app (compressed ones are inflated in memory)."""
    members, todo = [], [f for f in files if f[4] in (1, 2) or ext_of(f[0]) in INTERESTING_EXT]
    if len(todo) > 300:
        incomplete(r, f'{len(todo) - 300:,} files bundled in this app were not checked (limit of 300)')
    for k, (name, off, sz, csz, typ) in enumerate(todo[:300]):
        if ctx_expired(ctx) or depth >= MAX_NEST:
            incomplete(r, f'{len(todo) - k:,} files bundled in this app were not checked (time/size limit)')
            break
        try:
            raw = bytes(data[off:off + (csz or sz)])
            blob = zlib.decompressobj(-15).decompress(raw, min(sz, 64 * MB) or 1) if csz else raw[:64 * MB]    # 0 would mean no limit
        except zlib.error:
            add(r, 10, f'bundled file "{name[:60]}" is damaged')
            continue
        ctx['budget'] -= len(blob)
        if csz and not sz and blob:
            incomplete(r, 'a file bundled in this app gives a false size, so it was not checked')
        sub = new_result(r['path'] + '!' + name, sz)
        sub['name'] = os.path.basename(name)
        try:
            analyze_blob(sub, name, blob, ctx, depth + 1, size=sz)
        except Exception as e:
            sub['error'] = str(e)[:100]
        finalize(sub)
        members.append(sub)
    merge_members(r, members)


def installer_payloads(r, data, kind, ctx, depth, truncated):
    """Looks inside self-extracting programs (an archive glued after the program) and MSI packages (cabinets stored
    inside), and scans the files they would install. Nothing is installed or run."""
    if truncated:
        return
    subs = []
    files = dotnet_bundle(data, pe_image_end(data)) if kind == 'pe' else None
    if files:
        dotnet_bundle_members(r, data, files, ctx, depth)
        return
    if kind == 'pe':
        end = pe_image_end(data)
        if end and len(data) - end > 4096:
            head = bytes(data[end:end + 1 * MB])
            for sig, k in SFX_SIGS:
                i = head.find(sig)
                if i >= 0:
                    r['details']['installer'] = f'self-extracting {k.upper()} archive'
                    sub = _scan_carved(r, bytes(data[end + i:]), k, f'appended {k.upper()} archive', ctx, depth)
                    if sub:
                        subs.append(sub)
                    break
            else:
                if head.find(b'PK\x03\x04') >= 0 and depth < MAX_NEST:
                    sub = new_result(r['path'] + '!appended ZIP archive', len(data) - end)
                    sub['name'], sub['kind'] = 'appended ZIP archive', 'zip'
                    r['details']['installer'] = 'self-extracting ZIP archive'
                    analyze_zip(sub, io.BytesIO(bytes(data)), 'payload.zip', ctx, depth + 1)
                    finalize(sub)
                    subs.append(sub)
    elif kind == 'ole':
        missed = []
        cabs = ole_big_streams(data, 64, b'MSCF\x00\x00\x00\x00', missed)
        if cabs:
            r['details']['installer'] = f'{len(cabs)} cabinet(s) of files inside'
        if missed:
            incomplete(r, f'{len(missed)} more cabinet(s) of files in this installer were not opened (limit)')
        for n, cab in enumerate(cabs, 1):
            sub = _scan_carved(r, cab, 'cab', f'installer files (cabinet {n})', ctx, depth)
            if sub:
                subs.append(sub)
    if subs:
        merge_members(r, subs)


UNPACK_SECONDS = 60.0


def analyze_libarchive(r, path, kind, ctx, depth):
    """7z, RAR and CAB: Windows' tar.exe re-packs the entries as a tar stream on its stdout, which is read here.
    Nothing is extracted to disk and nothing inside is run."""
    try:
        packed = max(os.path.getsize(path), 1)
    except OSError:
        packed = 1
    cap = max(0, min(ctx['budget'], 1 * GB))
    try:
        # Read from its input ("@-"), not by name: tar.exe cannot open a name with letters outside the PC's own language.
        with open_shared(path) as src_file:
            p = subprocess.Popen([TAR_EXE, '-cf', '-', '--format', 'pax', '@-'], stdin=src_file,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 creationflags=(0x08000000 | 0x00004000) if IS_WINDOWS else 0)   # no window, low priority
    except OSError as e:
        r['details']['note'] = f'{kind.upper()} contents could not be opened ({e.__class__.__name__})'
        _incomplete(r, f'{kind.upper()} contents were not checked')
        return
    left = max(1.0, min(UNPACK_SECONDS, ctx['deadline'] - time.time()))
    timed_out = threading.Event()

    def stop():
        if p.poll() is None:            # not when it has already written everything
            timed_out.set()
            p.kill()
    timer = threading.Timer(left, stop)
    timer.daemon = True
    timer.start()
    enough = time.time() + left * 0.6   # from then on files are only listed: the names, and whether it needs a password, still count
    members, dangerous_names, declared, n, analysed, stopped, err, skipped = [], [], 0, 0, 0, '', '', 0
    src = _Capped(p.stdout, cap)
    try:
        with tarfile.open(fileobj=io.BufferedReader(src, 1 * MB), mode='r|') as tf:
            for ti in tf:
                n += 1
                if n > 20000:
                    bomb(r, f'more than 20,000 entries (designed to exhaust programs that list or extract it)')
                    break
                if ctx_expired(ctx):
                    stopped = 'the scan ran out of time'
                    break
                if not ti.isfile():
                    continue
                declared += ti.size
                mname = ti.name
                mext = ext_of(mname)
                name_checks(r, mname, 'inside archive: ')
                if '..' in mname.replace('\\', '/').split('/') or mname.startswith(('/', '\\')) or mname[1:3] == ':\\':
                    add(r, 20, f'entry "{mname[:60]}" would be written outside the extraction folder')
                if ti.size > 2 * GB and ti.size > 200 * packed:
                    bomb(r, f'"{mname[:60]}" unpacks to {human(ti.size)} from a {human(packed)} archive')
                    break
                if declared > 20 * GB:
                    bomb(r, f'archive declares {human(declared)} of contents')
                    break
                if mext in DANGEROUS:
                    dangerous_names.append(mname)
                # The files come in the archive's own order, so programs and scripts have a limit of their own:
                # any number of harmless files in front of one must not keep it from being opened.
                limit = 800 if mext in DANGEROUS else 400
                f, head = None, b''
                if mext not in INTERESTING_EXT and (ti.size > 2 * MB or analysed >= limit):
                    f = tf.extractfile(ti) if ti.size >= 64 else None
                    head = f.read(20) if f else b''
                    if not is_program_start(head):
                        skipped += ti.size <= 2 * MB and ti.size > 0        # small files are read whole, up to the limit
                        continue
                    limit = 800
                if analysed >= limit or time.time() > enough:
                    skipped += 1
                    continue
                if ti.size > src.left:
                    stopped = 'it is larger than Ellis reads in one scan'
                    break
                f = f or tf.extractfile(ti)
                if not f:
                    continue
                data = head + f.read(min(ti.size, 64 * MB) - len(head))
                ctx['budget'] -= len(data)
                analysed += 1
                sub = new_result(r['path'] + '!' + mname, ti.size)
                sub['name'] = os.path.basename(mname.replace('\\', '/'))
                try:
                    analyze_blob(sub, mname, data, ctx, depth + 1, size=ti.size)
                except Exception as e:
                    sub['error'] = str(e)[:100]
                finalize(sub)
                members.append(sub)
    except Exception as e:
        err = e.__class__.__name__
    finally:
        try:
            p.kill()
        except OSError:
            pass
        timer.cancel()
        try:
            msg = p.stderr.read(4096).decode('utf-8', 'replace').lower()
        except (OSError, ValueError):
            msg = ''
        p.wait()
        p.stdout.close()
        p.stderr.close()
    if skipped:
        incomplete(r, f'{skipped:,} more files inside were not opened (too many, or no time left)')
    if not stopped and not r['bomb']:
        stopped = 'the scan ran out of time' if timed_out.is_set() else 'it is larger than Ellis reads in one scan' if src.hit else ''
    r['details']['entries'] = f'{n:,}' + ('' if not (stopped or err or msg) else '+')
    if r['bomb']:
        pass
    elif 'encrypt' in msg or 'passphrase' in msg or 'password' in msg:
        if dangerous_names:
            add(r, 30, 'password-protected archive hiding program/script files - antivirus cannot look inside')
        else:
            add(r, 20, 'password-protected archive (Ellis cannot look inside)')
        _incomplete(r, 'password-protected: contents not checked')
    elif n == 0 and (err or msg or p.returncode) and not timed_out.is_set():
        add(r, 20, f'Ellis could not open this {kind.upper()} archive (damaged, password-protected or an unusual '
                   f'variant) - check the files after extracting')
        _incomplete(r, f'{kind.upper()} contents were not checked')
    elif err or (msg and 'error' in msg) or stopped:
        incomplete(r, f'only part of this {kind.upper()} archive could be checked'
                      + (f' ({stopped})' if stopped else ' (damaged or unusual entries)'))
    if dangerous_names:
        add(r, 5, f'contains {len(dangerous_names)} program/script file(s), e.g. {dangerous_names[0][:60]}')
    merge_members(r, members)


def analyze_iso(r, data, ctx, depth, truncated=False):
    """ISO-9660 reader. Reads the plain file list and the Joliet one (the long names Windows shows), because the two
    can be made to list different files. A UDF file list, which Windows prefers when there is one, is not read:
    the result then says so instead of reading as checked."""
    try:
        roots, udf = [], False
        for sec in range(16, 64):
            off = sec * 2048
            ident = bytes(data[off + 1:off + 6])
            if ident in (b'BEA01', b'NSR02', b'NSR03', b'TEA01'):
                udf = True
                continue
            if ident != b'CD001':
                break
            typ = data[off]
            if typ == 1:
                roots.append((off + 156, 'latin1'))
            elif typ == 2 and bytes(data[off + 88:off + 91]) in (b'%/@', b'%/C', b'%/E'):
                roots.append((off + 156, 'utf-16-be'))
        udf = udf or any(bytes(data[s * 2048 + 1:s * 2048 + 6]) in (b'BEA01', b'NSR02', b'NSR03') for s in range(16, 64))
        if not roots:
            add(r, 3, 'disk image contents not inspected (UDF/other format)')
            _incomplete(r, 'this disk image format is not opened, so its contents were not checked')
            return
        entries, budget, cut = [], {'records': 0}, {'deep': False, 'short': False}

        def walk_dir(lba, ln, prefix, lvl, enc, seen, out):
            if lba in seen:                         # a folder that lists itself or an earlier folder
                return
            seen.add(lba)
            off, end = lba * 2048, lba * 2048 + min(ln, 4 * MB)
            cut['short'] |= end > len(data)
            while off < end and off < len(data):
                budget['records'] += 1
                if budget['records'] > 50000 or ctx_expired(ctx):
                    raise OverflowError
                rl = data[off]
                if rl == 0:
                    off = (off // 2048 + 1) * 2048
                    continue
                if rl < 34:
                    raise struct.error('directory record too short')
                elba = struct.unpack_from('<I', data, off + 2)[0]
                esz = struct.unpack_from('<I', data, off + 10)[0]
                flags = data[off + 25]
                nl = data[off + 32]
                rawname = bytes(data[off + 33:off + 33 + nl])
                if rawname not in (b'\x00', b'\x01'):
                    nm = rawname.decode(enc, 'replace').split(';')[0]
                    if flags & 2:
                        if lvl < 16:
                            walk_dir(elba, esz, prefix + nm + '/', lvl + 1, enc, seen, out)
                        else:
                            cut['deep'] = True
                    else:
                        out.append((prefix + nm, elba, esz, bool(flags & 1)))
                off += rl
                if len(out) > 5000:
                    raise OverflowError
        trees, lists_cut = [], udf                  # with a UDF list Windows shows that one, not these two
        try:
            for root, enc in roots:
                lba, ln = struct.unpack_from('<I', data, root + 2)[0], struct.unpack_from('<I', data, root + 10)[0]
                out = []
                trees.append((enc, out))
                walk_dir(lba, ln, '', 0, enc, set(), out)
        except OverflowError:
            lists_cut = True
            incomplete(r, f'stopped reading the disk image\'s folders after {sum(len(t[1]) for t in trees):,} files (limit)')
        if cut['deep']:
            incomplete(r, 'folders nested more than 16 deep in the disk image were not opened')
        if udf:
            incomplete(r, 'the disk image also has a UDF file list (the one Windows uses), which Ellis does not read')
        # Joliet names first (they are what Windows shows), then anything only the plain list has. Two names may share
        # one piece of data, and what counts is what Windows would do with each: README.TXT must not hide RUN.BAT.
        # The plain list cuts endings to three letters, so that much of them is compared.
        trees.sort(key=lambda t: t[0] != 'utf-16-be')
        have = set()
        for enc, out in trees:
            for e in out:
                k = (e[1], e[2], ext_of(e[0])[:3])
                if k not in have or e[2] == 0:
                    entries.append(e)
                have.add(k)
        beyond = sum(1 for e in entries if e[2] and e[1] * 2048 + e[2] > len(data))
        if truncated:
            incomplete(r, f'only the first {human(len(data))} of this disk image was read')
        elif beyond or cut['short']:
            incomplete(r, 'the disk image is damaged or cut short: ' + (f'{beyond:,} files in it lie' if beyond else 'part of its file list lies')
                       + ' past its end, so not everything was checked')
        if len(trees) > 1:
            sets = [{(e[1], e[2]) for e in out if e[2]} for _, out in trees]
            # Only lists that were read whole can be compared. A file that lies past the end changes nothing here:
            # one bad entry must not switch this off.
            if sets[0] != sets[1] and not (lists_cut or cut['deep'] or cut['short']):
                add(r, 25, 'disk image lists different files to Windows than to other tools - a way to hide what is inside')
    except (struct.error, IndexError):
        add(r, 6, 'disk image is damaged')
        _incomplete(r, 'the disk image is damaged, so not all of it was checked')
        return
    image_files(r, entries, lambda e: bytes(data[e[1] * 2048: e[1] * 2048 + min(e[2], 64 * MB)]), ctx, depth,
                peek=lambda e: bytes(data[e[1] * 2048: e[1] * 2048 + min(e[2], 20)]))


PEEK_MAX = 20000                # files in one image whose first bytes are read to see what they really are
IMPORTS_MAX = 65536             # imported functions read from one program; real ones have a few thousand


def is_program_start(head):
    return head[:2] == b'MZ' or head[:20] == LNK_MAGIC


def image_files(r, entries, read, ctx, depth, peek=None):
    """The files found in a disk image (.iso, .vhd, .vhdx): what the layout says, then each file that could carry an
    attack is opened. entries: (name, anything `read` needs, size, hidden); read(entry) returns the file's bytes.
    peek(entry) returns a file's first 20 bytes: with it, a file whose name says "picture" but which starts like a
    program or a shortcut is opened too."""
    r['details']['image files'] = ', '.join(e[0] for e in entries[:12]) + (' ...' if len(entries) > 12 else '')
    hidden = [e for e in entries if e[3]]
    exts = {ext_of(e[0]) for e in entries}
    if hidden:
        add(r, 20, f'disk image contains hidden files ({", ".join(e[0] for e in hidden[:4])})')
    if 'lnk' in exts and exts & {'dll', 'exe', 'bat', 'cmd', 'vbs', 'js', 'ps1'}:
        add(r, 30, 'disk image with a shortcut plus programs/scripts - the classic malware ISO layout')
    members, unopened = [], []
    todo = [e for e in entries if ext_of(e[0]) in INTERESTING_EXT]
    if peek:
        rest = [e for e in entries if ext_of(e[0]) not in INTERESTING_EXT and e[2] >= 64]
        for k, e in enumerate(rest[:PEEK_MAX]):
            if ctx_expired(ctx):
                rest = rest[:k] + rest      # so the count below says how many were not looked at
                break
            try:
                head = peek(e)
            except Exception:
                unopened.append(e[0])
                continue
            if is_program_start(head):
                todo.append(e)
        if len(rest) > PEEK_MAX:
            incomplete(r, f'{len(rest) - PEEK_MAX:,} files in the disk image were not looked at (limit of {PEEK_MAX:,})')
    todo.sort(key=lambda e: ext_of(e[0]) not in DANGEROUS and ext_of(e[0]) in INTERESTING_EXT)
    if len(todo) > 100:
        incomplete(r, f'{len(todo) - 100:,} more files in the disk image were not opened (limit of 100)')
    for k, e in enumerate(todo[:100]):
        if ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k:,} files in the disk image were not opened (time/size limit)')
            break
        nm, esz = e[0], e[2]
        try:
            blob = read(e)
        except Exception:
            unopened.append(nm)
            continue
        ctx['budget'] -= len(blob)
        sub = new_result(r['path'] + '!' + nm, esz)
        if len(blob) >= esz:
            listed_hash(sub, blob)
        analyze_blob(sub, nm, blob, ctx, depth + 1, size=esz)
        finalize(sub)
        members.append(sub)
    if unopened:
        incomplete(r, f'could not open "{unopened[0][:60]}" in the disk image'
                      + (f' and {len(unopened) - 1:,} more' if len(unopened) > 1 else ''))
    merge_members(r, members)


def analyze_disk(r, data, ctx, depth, truncated=False, raw=False):
    """Virtual hard disks (.vhd of both kinds, .vhdx). Windows mounts one on a double-click and shows its files like
    a folder's, so they are found the way Windows finds them (partition table, then FAT, exFAT or NTFS) and each is
    checked. Nothing is mounted. Whatever cannot be followed is said, and the result is then never "No threats found".
    raw=True: a bare copy of a disk (.img and the like). Windows does not mount one on a double-click, so it gets no
    points for being one; its files are checked the same way."""
    if not raw:
        add(r, 10, 'virtual hard disk file - sometimes used to smuggle malware past security warnings')
    if depth > MAX_NEST:
        bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        return
    try:
        files, notes = diskimage.files_in(data, lambda: ctx_expired(ctx), raw=raw)
    except Exception:
        incomplete(r, 'this disk image could not be opened, so its contents were not checked')
        return
    for text in notes:
        incomplete(r, text)
    if truncated:
        incomplete(r, f'only the first {human(len(data))} of this disk image was read')
    # A Windows-formatted disk always has hidden housekeeping files of its own; only a hidden program is worth a word.
    entries = [(nm, rd, size, hid and ext_of(nm) in DANGEROUS) for nm, size, hid, rd in files]
    image_files(r, entries, lambda e: e[1](64 * MB), ctx, depth, peek=lambda e: e[1](20))


RTF_READ = 32 * MB
_RTF_TOKEN = re.compile(rb'([0-9a-fA-F]+)|\\bin(-?\d+) ?|\\[a-zA-Z]+(?:-?\d+)? ?|\\\'[0-9a-fA-F]{2}|\\.|[{}]|\\|[^0-9a-fA-F\\{}]+', re.S)


def _rtf_hex(b, pos):
    """The bytes written as hex after \\objdata, up to the end of its group -> (bytes, where it stopped). Word skips
    line breaks, spaces, other control words and whole {\\*...} groups in between, so they are skipped here too."""
    out, digits, depth, skip, n = [], [], 0, None, len(b)
    while pos < n:
        m = _RTF_TOKEN.match(b, pos)
        if not m:
            break
        t = m.group()
        pos = m.end()
        c = t[0]
        if c == 0x7b:                                       # {
            depth += 1
            if skip is None and b[pos:pos + 2] == b'\\*':
                skip = depth
        elif c == 0x7d:                                     # }
            if depth == 0:
                break
            if skip == depth:
                skip = None
            depth -= 1
        elif skip is not None:
            continue
        elif m.group(1) is not None:
            digits.append(t)
        elif m.group(2) is not None:                        # \binN: the next N bytes are the data as it is
            raw = b[pos:pos + max(0, int(m.group(2)[:15]))]
            hx = b''.join(digits)
            out += [bytes.fromhex(hx[:len(hx) & ~1].decode()), raw]
            digits = []
            pos += len(raw)
    hx = b''.join(digits)
    out.append(bytes.fromhex(hx[:len(hx) & ~1].decode()))
    return b''.join(out), pos


def rtf_objects(b, limit=20):
    """The contents of the objects embedded in an RTF document -> (list of bytes, True if there were more than
    `limit`)."""
    out, pos = [], 0
    while True:
        i = b.find(b'\\objdata', pos)
        if i < 0:
            return out, False
        pos = i + 8
        k = i
        while k > 0 and b[k - 1] == 0x5c:
            k -= 1
        if (i - k) & 1 or b[pos:pos + 1].isalpha():         # "\\objdata" is the text \objdata; \objdatax another word
            continue
        if len(out) >= limit:
            return out, True
        raw, pos = _rtf_hex(b, pos)
        out.append(raw)


def _ole1_object(d):
    """An embedded object as RTF stores it (OLE 1.0) -> (class name, contents or None for a link, True if cut short),
    or None when it does not read as one."""
    try:
        _ver, fmt, n = struct.unpack_from('<III', d, 0)
        if fmt not in (1, 2) or n > 256:
            return None
        cls = d[12:12 + n].split(b'\x00')[0].decode('latin1')
        p = 12 + n
        for _ in range(2):                                  # two more names, each with its length in front
            p += 4 + struct.unpack_from('<I', d, p)[0]
        if fmt == 1:
            return cls, None, False
        size = struct.unpack_from('<I', d, p)[0]
        return cls, d[p + 4:p + 4 + size], p + 4 + size > len(d)
    except struct.error:
        return None


def _ole_package(d):
    """A "Package" object (a file dropped into a document) -> (file name, contents or None, True if cut short), or
    None. It carries three names; if any of them is a program's, that is the one used."""
    try:
        if d[:2] != b'\x02\x00':
            return None
        e1 = d.index(b'\x00', 2)
        e2 = d.index(b'\x00', e1 + 1)
        kind, n = struct.unpack_from('<HI', d, e2 + 3)
        names = [d[2:e1], d[e1 + 1:e2], d[e2 + 9:e2 + 9 + n].split(b'\x00')[0]]
        names = [re.sub(r'[\x00-\x1f!]', '', x.decode('latin1').replace('\\', '/').rsplit('/', 1)[-1])[:120] for x in names]
        name = next((x for x in names if ext_of(x) in DANGEROUS), names[0] or names[1] or 'packaged file')
        if kind != 3:
            return name, None, False
        # the third name is followed by the file; its end is found by its stated length, or failing that by its end mark
        for p in (e2 + 9 + n, d.find(b'\x00', e2 + 9) + 1):
            if 0 < p <= len(d) - 4 and p + 4 + struct.unpack_from('<I', d, p)[0] <= len(d):
                break
        else:
            p = e2 + 9 + n
        size = struct.unpack_from('<I', d, p)[0]
        return name, d[p + 4:p + 4 + size], p + 4 + size > len(d)
    except (struct.error, ValueError):
        return None


_PACKAGE_HEAD = re.compile(rb'\x02\x00[^\x00]{1,260}\x00[^\x00]{1,260}\x00\x00\x00\x03\x00', re.S)


def _carved_packages(b, limit=8):
    """Files packaged inside an embedded document of the newer kind (a Compound File): found by the way a package
    starts, wherever in the document it lies -> [(file name, contents)]."""
    out, tries = [], 0
    for m in _PACKAGE_HEAD.finditer(b):
        tries += 1
        pack = _ole_package(b[m.start():m.start() + 64 * MB])
        if pack and pack[1] is not None and not pack[2]:
            out.append(pack[:2])
        if len(out) >= limit or tries >= 64:
            break
    return out


def analyze_rtf(r, data, ctx, depth):
    """Objects embedded in an RTF document: a file dropped into it (Word shows an icon; a double-click runs it) or
    another document. Each is taken out of its hex text and checked like a file in an archive."""
    objs, more = rtf_objects(bytes(data[:RTF_READ]))
    if not objs:
        return
    r['details']['embedded objects'] = f'{len(objs)}' + ('+' if more else '')
    if depth >= MAX_NEST:
        incomplete(r, 'objects embedded in this document were not opened (nested too deep)')
        return
    found, members, unread = [], [], 0
    for k, raw in enumerate(objs, 1):
        obj = _ole1_object(raw)
        if obj is None:
            unread += 1
            continue
        cls, blob, short = obj
        name = f'embedded object {k}' + (f' ({re.sub(r"[^A-Za-z0-9. _-]", "", cls)[:40]})' if cls else '')
        if blob is not None and cls.lower() == 'package':
            pack = _ole_package(blob)
            if pack is None:
                unread += 1
                continue
            name, blob, short = pack[0], pack[1], short or pack[2]
        if blob is None:                                    # a link to a file elsewhere: nothing is stored here
            continue
        unread += short
        found.append((name, blob))
        if blob[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            found += _carved_packages(blob)
    for k, (name, blob) in enumerate(found):
        if k >= 40 or ctx_expired(ctx):
            incomplete(r, 'not every object embedded in this document was opened (time/size limit)')
            break
        ctx['budget'] -= len(blob)
        name_checks(r, name, 'embedded object: ')
        sub = new_result(r['path'] + '!' + name, len(blob))
        sub['name'] = name
        listed_hash(sub, blob)
        try:
            analyze_blob(sub, name, blob[:64 * MB], ctx, depth + 1, size=len(blob))
        except Exception as e:
            sub['error'] = str(e)[:100]
        finalize(sub)
        members.append(sub)
        if sub['kind'] in ('pe', 'script', 'lnk', 'urlfile') or ext_of(name) in DANGEROUS:
            add(r, 25, 'document has an embedded program or script')
    if more:
        incomplete(r, f'only the first {len(objs)} objects embedded in this document were opened')
    if unread:
        incomplete(r, f'{unread} object(s) embedded in this document could not be read, so they were not checked')
    merge_members(r, members)


MAIL_READ = 32 * MB


def _mail_name(part):
    """The file name of an attachment, as a mail program would show it."""
    import email.header
    try:
        name = part.get_filename() or ''
        if '=?' in name:
            name = str(email.header.make_header(email.header.decode_header(name)))
    except Exception:
        name = ''
    return re.sub(r'[\x00-\x1f!]', '', str(name).replace('\\', '/').rsplit('/', 1)[-1])[:200]


def analyze_eml(r, data, ctx, depth):
    """An e-mail saved as a file (.eml): its attachments, and those of any message forwarded inside it, are decoded
    in memory and checked like the files in an archive."""
    import email
    todo, sealed, parts = [], False, 0
    raw = bytes(data[:MAIL_READ])
    if raw.count(b'\n--') > 20000:              # the mail reader cannot be stopped half-way, so it is not started
        incomplete(r, 'this e-mail has too many parts to read, so its attachments were not checked')
        return
    try:
        msg = email.message_from_bytes(raw)
        for part in msg.walk():
            parts += 1
            if parts > 5000:
                break
            ctype = part.get_content_type()
            if ctype in ('application/pkcs7-mime', 'application/x-pkcs7-mime', 'multipart/encrypted'):
                sealed = True
            if part.is_multipart():
                continue
            name = _mail_name(part)
            disp = str(part.get('Content-Disposition') or '').lower()
            if not name and (ctype.startswith('text/') and 'attachment' not in disp or 'pkcs7' in ctype or 'pgp' in ctype):
                continue                                    # the message itself, or a signature
            todo.append((name or f'attachment {len(todo) + 1}', part))
    except Exception:
        incomplete(r, 'this e-mail file could not be read, so its attachments were not checked')
        return
    if parts > 5000:
        incomplete(r, 'this e-mail has more than 5,000 parts; the rest were not checked')
    if sealed:
        incomplete(r, 'this e-mail is encrypted or sealed, so what it carries could not be checked')
    r['details']['attachments'] = ', '.join(n for n, _ in todo[:12]) + (' ...' if len(todo) > 12 else '') if todo else 'none'
    dangerous_names = [n for n, _ in todo if ext_of(n) in DANGEROUS]
    todo.sort(key=lambda x: (ext_of(x[0]) not in DANGEROUS, ext_of(x[0]) not in INTERESTING_EXT))
    members, unopened = [], []
    for k, (name, part) in enumerate(todo):
        if k >= 200 or ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k:,} of {len(todo):,} attachments were not opened ' + ('(limit of 200)' if k >= 200 else '(time/size limit)'))
            break
        name_checks(r, name, 'attachment: ')
        try:
            blob = part.get_payload(decode=True)
            if not isinstance(blob, bytes):
                raise ValueError('no content')
        except Exception:
            unopened.append(name)
            continue
        ctx['budget'] -= len(blob)
        sub = new_result(r['path'] + '!' + name, len(blob))
        sub['name'] = name
        listed_hash(sub, blob)
        try:
            analyze_blob(sub, name, blob[:64 * MB], ctx, depth + 1, size=len(blob))
        except Exception as e:
            sub['error'] = str(e)[:100]
        finalize(sub)
        members.append(sub)
    if unopened:
        incomplete(r, f'could not open the attachment "{unopened[0][:60]}"' + (f' and {len(unopened) - 1:,} more' if len(unopened) > 1 else ''))
    if dangerous_names:
        add(r, 5, f'contains {len(dangerous_names)} program/script file(s), e.g. {dangerous_names[0][:60]}')
    merge_members(r, members)


# ----------------------------------------------------------------------------- dispatcher
MAX_NEST = 4                    # archives inside archives: zip, gz/bz2/xz, tar and ISO alike


SCRIPT_READ = 32 * MB      # scripts are read in 4 MB windows up to this size
# ----------------------------------------------------------------------------- the code of Electron apps (app.asar)
# An Electron program is the same browser engine in every app. What the app does is JavaScript next to it, in
# resources\app.asar or resources\app, and neither the program's signature nor its fingerprint says anything about
# that code. The whole code is searched for a few words first; only the text around them is given to the script rules.
# (All script rules on all scripts took 20 to 55 seconds for ordinary apps, while Gatekeeper keeps the program paused.)
# Harmless apps have one of these signs now and then, so one alone adds little. Together they add a lot.
APP_PIECE, APP_NEAR_MAX = 16 * MB, 8 * MB
APP_READ, APP_FILES, APP_KEYS = 512 * MB, 20000, 8000
_APP_VERSION_DIR = re.compile(r'[0-9a-f]{8,40}|(app-)?\d+(\.\d+)+', re.I)
ASAR_HEADER, ASAR_FILES = 32 * MB, 200000               # real ones: up to 6 MB and 23,000 files
APP_CODE_EXT = set('js cjs mjs json html htm jsc'.split())
_APP_QUOTED = (b'login data', b'local state', b'web data', b'dpapi', b'discordcanary', b'discordptb', b'lightcord',
               b'discord_desktop_core', b'tdata')        # everyday words: only as a whole name or a part of a path
_APP_WORDS = (b'cryptunprotectdata', b'os_crypt', b'logins.json', b'key4.db', b'cookies.sqlite', b'network\\cookies',
              b'network/cookies', b'dqw4w9wgxcq:', b'leveldb', b'telegram desktop', b'wallet.dat', b'exodus.wallet',
              b'\\exodus\\', b'electrum\\wallets', b'atomic\\local storage', b'ethereum\\keystore',
              b'local extension settings', b'nkbihfbeogaeaoehlefnkodbefgpgknn', b'bfnaelmomeimhlpmgjnjophhpkkoljpa',
              b'ibnejdfjmmkpcnlpebklmnkoeoihofec', b'hnfanknocfeofbddgcijnmhnfnkdnaad', b'discord.com/api/webhooks',
              b'discordapp.com/api/webhooks', b'api.telegram.org/bot')
_APP_NEAR = (b'mppreference', b'amsiutils', b'amsiinitfailed', b'amsiscanbuffer', b'disableantispyware',
             b'disablerealtimemonitoring', b'vssadmin', b'shadowcopy', b'bcdedit', b'wbadmin', b'powershell', b'pwsh')
# (two patterns that each start with fixed letters: as one pattern the search took ten times as long)
_APP_ESCAPES = re.compile(rb'\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){2,}'), re.compile(rb'\\u00[0-9a-f]{2}(?:\\u00[0-9a-f]{2}){2,}')
_APP_JOINTS = re.compile(r'["\'`,\[\]\s]+')              # spawn('vssadmin', ['delete', 'shadows']) is one command
_APP_FETCH_RUN = (Near(_DL, (200, 'line'), r'\s\|\s{0,20}(iex|invoke-expression)["\'`\s;)]'),
                  Near(r'\b(iex|invoke-expression)\s{0,5}[(&"\'$]', (80, 'line'), _DL, (200, 'line'), r'https?:|\$\{'))


class AppCode:
    """Collects the signs in an app's code, fed to it a file or an archive at a time."""

    def __init__(self):
        self.words, self.near, self.near_left, self.cut = set(), [], APP_NEAR_MAX, False
        self.scrambled, self.names, self.compiled, self.marks = 0, set(), '', set()
        self.size, self.sha = 0, hashlib.sha256()
        self.known = {s: s.encode() for s in IOCS['strings'] | IOCS['domains'] if len(s) >= 10}

    def feed(self, data, ctx=None):
        """False when the time ran out before all of it was read."""
        for pos in range(0, len(data), APP_PIECE):
            if ctx and (time.time() > ctx['deadline'] or ctx.get('cancel') and ctx['cancel'].is_set()):
                return False
            raw = bytes(data[pos:pos + APP_PIECE])
            self.size += len(raw)
            self.sha.update(raw)
            t = (bytes(data[max(0, pos - 1024):pos]) + raw).lower().replace(b'\\\\', b'\\')
            for rx in _APP_ESCAPES:
                t = rx.sub(self._letters, t)
            self._search(t)
        return True

    @staticmethod
    def _letters(m):
        s = m.group(0)
        return bytes.fromhex(s.replace(b'\\u00', b'').replace(b'\\x', b'').decode()).lower()

    def _search(self, t):
        self.words.update(w for w in _APP_WORDS if w not in self.words and w in t)
        for w in _APP_QUOTED:
            if w not in self.words and w in t and any(
                    x in t for x in (b'"%b"' % w, b"'%b'" % w, b'`%b`' % w, b'\\' + w, b'/' + w)):
                self.words.add(w)
        self.marks.update(s for s, b in self.known.items() if b in t)
        if t.count(b'_0x') >= 100:
            for m in re.finditer(rb'\b_0x[0-9a-f]{4,6}\b', t):
                self.scrambled += 1
                if len(self.names) < 1000:
                    self.names.add(m.group(0))
        spots = []
        for w in _APP_NEAR:
            i = t.find(w)
            while i >= 0 and len(spots) < 100000:
                spots.append(i)
                i = t.find(w, i + 200)
        self.cut |= len(spots) >= 100000
        end = 0
        for i in sorted(spots):
            a, b = max(end, i - 300), min(len(t), i + 700)
            if b <= a:
                continue
            if b - a > self.near_left:
                self.cut = True
                break
            self.near.append(('' if a == end and end else '\n') + t[a:b].decode('latin1'))
            self.near_left -= b - a
            end = b

    def signs(self):
        """[(points, text)]"""
        w, out = self.words, []
        shown = lambda *names: ', '.join(x.decode().strip('\\/:') for x in names if x in w)
        chrome_key = w & {b'local state', b'cryptunprotectdata', b'dpapi', b'os_crypt'}
        cookies = w & {b'network\\cookies', b'network/cookies'}
        firefox = w & {b'logins.json', b'key4.db', b'cookies.sqlite'}
        if b'login data' in w and (chrome_key or cookies or b'web data' in w) or cookies and chrome_key or len(firefox) >= 2:
            out.append((12, 'looks for passwords or cookies saved in browsers ('
                        + shown(b'login data', b'local state', *sorted(cookies), *sorted(firefox)) + ')'))
        other = w & {b'discordcanary', b'discordptb', b'lightcord'}
        if b'dqw4w9wgxcq:' in w or other and w & {b'leveldb', b'discord_desktop_core'} or {b'telegram desktop', b'tdata'} <= w:
            out.append((12, 'looks for Discord or Telegram logins'))
        wallets = w & {b'wallet.dat', b'exodus.wallet', b'\\exodus\\', b'electrum\\wallets', b'atomic\\local storage',
                       b'ethereum\\keystore'}
        if len(wallets) >= 2 or b'local extension settings' in w and any(len(x) == 32 and x.isalpha() for x in w):
            out.append((12, 'looks for crypto wallets'))
        steals = len(out)
        if w & {b'discord.com/api/webhooks', b'discordapp.com/api/webhooks', b'api.telegram.org/bot'}:
            out.append((10, 'has a Telegram bot or Discord webhook address (a common way to send away stolen data)'))
            if steals:
                out.append((25, 'can send away what it finds there'))
        near = ''.join(self.near)
        texts = [near, '\n'.join(_APP_JOINTS.sub(' ', x) for x in near.split('\n'))]
        for name in ('tries to switch off or blind antivirus', 'deletes backups or restore points (ransomware behaviour)'):
            pts, rx = next((p, rx) for p, text, rx in SCRIPT_RULES if text == name)
            if any(rule_hit(rx, x) for x in texts):
                out.append((pts, name))
        if any(map(ps_hidden_encoded, texts)):
            out.append((20, 'starts PowerShell hidden with an encoded command, so what it does cannot be read'))
        if any(rule_hit(_APP_FETCH_RUN, x) for x in texts):
            out.append((20, 'has PowerShell download something from the internet and run it'))
        if self.scrambled >= 200 and len(self.names) >= 30:
            out.append((10, 'is partly scrambled on purpose, so that it cannot be read'))
        if self.compiled:
            out.append((10, f'is partly compiled ("{self.compiled[:60]}"), so Ellis cannot read it'))
        if self.marks:
            out.append((45, f'contains text found in malware samples ({", ".join(sorted(self.marks)[:3])})'))
        return out


def app_code_reasons(r, code, what):
    """Adds the signs. They count in full: a signature or a well-known fingerprint belongs to the program file, not to
    this code (see finalize)."""
    signs = code.signs()
    for pts, text in signs:
        add(r, pts, f'{what} {text}', True)
    r['app_code'] = sum(p for p, _ in signs)
    if code.compiled:
        _incomplete(r, 'part of the app\'s code is compiled')
    if code.cut:
        incomplete(r, 'the app\'s code has more commands in it than Ellis checks')


def asar_files(data):
    """[(name, offset, size)] of the files packed in an Electron archive, or None when its list cannot be read."""
    try:
        four, outer, inner, length = struct.unpack_from('<4I', data, 0)
        if four != 4 or not 2 <= length <= min(ASAR_HEADER, len(data) - 16) or inner + 4 != outer or length > inner:
            return None
        base, out, todo = 8 + outer, [], [('', json.loads(bytes(data[16:16 + length])))]
        while todo:
            pre, node = todo.pop()
            for name, x in node['files'].items():
                if 'files' in x:
                    todo.append((f'{pre}{name}/', x))
                elif 'offset' in x and not x.get('unpacked'):
                    off, size = base + int(x['offset']), int(x['size'])
                    if min(int(x['offset']), size) < 0:
                        return None
                    out.append((pre + name, off, size))
                if len(out) + len(todo) > ASAR_FILES:
                    return None
        return out
    except (struct.error, ValueError, OverflowError, TypeError, KeyError, AttributeError, RecursionError):
        return None


def analyze_asar(r, data, size, ctx, depth):
    """An Electron archive on its own: the signs in its code, and the programs and archives packed in it."""
    code, members, skipped, files = AppCode(), [], 0, asar_files(data)
    if not feed_archive(code, data, ctx, files):
        incomplete(r, 'the time ran out before all of this app\'s code was read')
    if len(data) < size:
        incomplete(r, f'only the first {human(len(data))} of this app\'s code was checked')
    elif files is None:
        incomplete(r, 'the list of files in this Electron archive could not be read')
    for name, off, n in files or []:
        ext = ext_of(name)
        if n < 64 or not (is_program_start(bytes(data[off:off + 20])) or ext in INTERESTING_EXT - WEB - {'js', 'mjs'}):
            continue
        if off + n > len(data):
            if len(data) >= size:
                incomplete(r, 'files in this Electron archive lie outside it')
            continue
        if len(members) >= 200 or ctx_expired(ctx):
            skipped += 1
            continue
        body = bytes(data[off:off + min(n, 64 * MB)])
        ctx['budget'] -= len(body)
        sub = new_result(r['path'] + '!' + name, n)
        analyze_blob(sub, name, body, ctx, depth + 1, size=n)
        finalize(sub)
        members.append(sub)
    if skipped:
        incomplete(r, f'{skipped:,} more programs or scripts inside were not opened (time/size limit)')
    if files is not None:
        r['details']['entries'] = f'{len(files):,}'
    app_code_reasons(r, code, 'this app code')
    merge_members(r, members, app=True)


def app_code_places(exe):
    """The folders "resources" an Electron program can take its code from: the one next to it and, as in VS Code, those in
    folders next to it that are named after a version. All of them: which one is used is up to the program."""
    top = os.path.dirname(exe)
    try:
        versions = sorted(d for d in os.listdir(top) if _APP_VERSION_DIR.fullmatch(d))
    except OSError:
        versions = []
    return [p for p in (os.path.join(top, d, 'resources') for d in ['', *versions]) if os.path.isdir(p)]


def _app_files(places, limit):
    """(files, whole): the files in these folders with their subfolders. whole is False when that is not all: more than
    limit, a folder that cannot be listed, or a link to another folder. Links are not followed, since two of them that
    point back never end."""
    files, whole, folders, todo = [], True, 0, places[::-1]
    while todo:
        folders += 1
        if len(files) > limit or folders > limit:
            return files, False
        try:
            with os.scandir(todo.pop()) as it:
                rows = sorted(it, key=lambda e: e.name)
        except OSError:
            whole = False
            continue
        subs = []
        for e in rows:
            try:
                if e.is_symlink() or e.is_junction():
                    whole = False
                elif e.is_dir(follow_symlinks=False):
                    subs.append(e.path)
                else:
                    files.append(e.path)
            except OSError:
                whole = False
        todo += subs[::-1]
    return files, whole


def app_code_keys(exe):
    """One short text for all files of an Electron program's code as they are now (path and _cache_key), or None when
    they are too many to keep track of or not all can be seen."""
    files, whole = _app_files(app_code_places(exe), APP_KEYS)
    if not whole or len(files) > APP_KEYS:
        return None
    try:
        return hashlib.sha256(repr([(p, _cache_key(os.stat(p), p)) for p in files]).encode('utf-8', 'replace')).hexdigest()
    except OSError:
        return None


def app_code_stamp(exe):
    """A short text that changes with the code an Electron program starts with; '' for a program without any. Used for
    every program that starts, so of a folder only the file that starts the app and the one that names it are taken."""
    out = []
    for res in app_code_places(exe):
        try:
            paths = [os.path.join(res, n) for n in sorted(os.listdir(res))[:200]]
        except OSError:
            continue
        for d in paths[:]:
            if (d.lower().endswith('.asar') or os.path.basename(d).lower() == 'app') and os.path.isdir(d):
                main = 'index.js'
                try:
                    with open(os.path.join(d, 'package.json'), encoding='utf-8') as f:
                        main = str(json.loads(f.read(MB)).get('main') or main)
                except (OSError, ValueError, AttributeError, RecursionError):
                    pass
                # The app wrote this name. A path on another computer must not make Ellis contact it.
                main = os.path.normpath(os.path.join(d, main))
                paths += [os.path.join(d, 'package.json')] + ([main, main + '.js'] if main.startswith(res + os.sep) else [])
        for p in paths:
            try:
                out.append((p, _cache_key(os.stat(p), p)))
            except (OSError, ValueError):
                pass
    return hashlib.sha1(repr(out).encode('utf-8', 'replace')).hexdigest()[:16] if out else ''


_UTF16_MARKS = b'\xff\xfe', b'\xfe\xff'


def _as_utf8(data):
    """A page may be written in UTF-16, where every other byte of a word is zero."""
    return data.decode('utf-16', 'replace').encode('utf-8', 'replace') if data[:2] in _UTF16_MARKS else data


def feed_archive(code, data, ctx, files):
    """Feeds an Electron archive to AppCode: as it is, and once more what is written in UTF-16. False when the time ran
    out."""
    if not code.feed(data, ctx):
        return False
    for name, off, n in files or []:
        ext = ext_of(name)
        if ext == 'jsc' and n >= 1024:
            code.compiled = code.compiled or name
        if ext in APP_CODE_EXT and bytes(data[off:off + 2]) in _UTF16_MARKS and \
                not code.feed(_as_utf8(bytes(data[off:off + min(n, 64 * MB)])), ctx):
            return False
    return True


ADDONS, ADDON_SECONDS = 40, 15


class AddOns:
    """The programs an Electron app loads into itself. They are DLLs, mostly named .node; whatever its name, such a file
    has one of these marks. Other DLLs and programs that come with an app are checked where they are used."""
    MARKS = b'napi_register_module', b'node_register_module'

    def __init__(self, ctx):
        self.ctx, self.end = ctx, min(ctx['deadline'], time.time() + ADDON_SECONDS)
        self.done, self.missed, self.risky = 0, 0, []

    def look(self, name, body, size, path=None):
        if ext_of(name) != 'node' and not any(x in body for x in self.MARKS):
            return
        if self.done >= ADDONS or time.time() > self.end:
            self.missed += 1
            return
        self.done += 1
        sub = new_result(path or name, size)
        sub['sha256'] = hashlib.sha256(body).hexdigest()
        analyze_blob(sub, os.path.basename(name), body, self.ctx, 1, size=size)
        finalize(sub)
        if sub['score'] >= 45 and path:
            for sig in check_signatures([path]).values():
                apply_signature(sub, *sig)
            finalize(sub)
        if sub['score'] >= 45:
            self.risky.append((name, sub))

    def reasons(self, r, code):
        """An add-on that rates High by itself counts. As inside an archive (merge_members), what it "could do" adds 19
        points at most. A signature on the program says nothing about its add-ons."""
        soft = 19
        for name, sub in sorted(self.risky, key=lambda x: -x[1]['score'])[:3]:
            code.sha.update(sub['sha256'].encode())
            pts = sub['score'] * 0.9
            if not (sub['known_malware'] or sub['bomb'] or any(h and p > 0 for p, t, h in sub['reasons'])):
                pts = min(pts, soft)
                soft -= pts
            if pts > 0:
                why = max(sub['reasons'], key=lambda x: x[0])[1]
                add(r, pts, f'its own code has the add-on "{name[-60:]}" ({sub["level"]}): {why}', True)
                r['app_code'] += pts
            r['known_malware'] = r['known_malware'] or sub['known_malware']


def electron_checks(r, path, ctx):
    """The code next to an Electron program on the disk. Its signs are added to the program: that is what runs it."""
    r['app_keys'] = app_code_keys(path)                 # before reading: see cache_put
    places = app_code_places(path)
    files, whole = _app_files(places, APP_FILES)
    code, addons, unread, used = AppCode(), AddOns(ctx), int(not whole), set()
    files.sort(key=lambda p: (ext_of(p) != 'asar', ext_of(p) not in APP_CODE_EXT))
    for p in files[:APP_FILES]:
        ext = ext_of(p)
        if ctx['deadline'] < time.time() or code.size > APP_READ:
            unread += 1
            break
        res = next(d for d in places if p.startswith(d + os.sep))
        short = os.path.join('resources', p[len(res) + 1:])
        try:
            with open_shared(p) as f:
                n = os.fstat(f.fileno()).st_size        # (read(64 MB) would set aside 64 MB for every small file)
                if ext == 'asar' and n:
                    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
                        packed = asar_files(m)
                        unread += (packed is None) + (not feed_archive(code, m, ctx, packed))
                        for name, off, k in packed or []:
                            if k >= 64 and m[off:off + 2] == b'MZ' and ext_of(name) != 'exe':
                                addons.look(f'{short}\\{name}', bytes(m[off:off + min(k, 64 * MB)]), k)
                elif ext != 'asar':
                    head = f.read(1024)
                    if head[:2] == b'MZ':
                        if ext != 'exe':
                            addons.look(short, head + f.read(max(0, min(n, 64 * MB) - len(head))), n, p)
                        continue
                    if ext == 'jsc' and len(head) == 1024:
                        code.compiled = code.compiled or os.path.basename(p)
                    if ext not in APP_CODE_EXT and b'\0' in head and head[:2] not in _UTF16_MARKS:
                        continue                        # a picture, a font: Node cannot run it as code
                    unread += not code.feed(_as_utf8(head + f.read(max(0, min(n, 64 * MB) - len(head)))), ctx)
                    unread += n > 64 * MB
        except (OSError, ValueError):
            unread += 1
            continue
        used.add('\\'.join(short.split('\\')[:2]))
    if not used:
        r['details']['app code'] = 'none found next to this program'
        incomplete(r, 'this app\'s own code was not found, so Ellis cannot say what the app does')
        return
    used = sorted(used, key=lambda x: (x.lower() not in ('resources\\app', 'resources\\app.asar'), '.asar' not in x.lower(), x))
    r['details']['app code'] = f'{", ".join(used[:4])}{" and more" if len(used) > 4 else ""} ({human(code.size)} read)'
    if unread or addons.missed:
        incomplete(r, 'not all of this app\'s own code could be read')
    app_code_reasons(r, code, f'its own code ({used[0]})')
    addons.reasons(r, code)
    if r['app_code'] >= 20 and r['sha256']:
        r['allow_id'] = hashlib.sha256(f'{r["sha256"]} {code.sha.hexdigest()}'.encode()).hexdigest()


def allow_id(r):
    """What an Allow is remembered by: the file's SHA-256. Every app made with the same Electron can have the very same
    program file, so when the app's own code has serious signs, the code is part of it."""
    return (r or {}).get('allow_id') or (r or {}).get('sha256') or ''


DRESSED_EXT = (SCRIPT | WEB | {'url', 'website'}) - {'jar', 'chm'}
READ_CAPS = {'script': SCRIPT_READ, 'urlfile': SCRIPT_READ, 'class': 4 * MB, 'lnk': 2 * MB, 'web': 16 * MB, 'pdf': 16 * MB,
             'chm': 16 * MB, 'ole': 32 * MB, 'onenote': 64 * MB, 'rtf': RTF_READ, 'eml': MAIL_READ}


def analyze_blob(r, name, data, ctx, depth, path=None, size=None, kind=None):
    size = len(data) if size is None else size
    kind = kind or sniff(data, name)
    r['kind'] = kind
    if kind in ('zip', 'gz', 'bz2', 'xz', 'tar', 'iso', 'eml', 'asar') and depth > MAX_NEST:
        bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        return
    ext = ext_of(name)
    name_checks(r, name)
    if kind == 'pe' and ext and ext not in PE_OK_EXT:
        if ext in LOOKS_HARMLESS:
            add(r, 40, f'is really a program disguised as a .{ext} file', True)
        else:
            add(r, 10, f'is a program with an unusual extension (.{ext})')
    if kind in ('zip', 'rar', '7z') and ext in LOOKS_HARMLESS - {'docx', 'xlsx', 'pptx'}:
        add(r, 15, f'is really an archive disguised as a .{ext} file')
    truncated = len(data) < size
    if kind == 'pe':
        analyze_pe(r, data, size, truncated)
        if ctx.get('aegis', True) and not truncated:
            aegis_check(r, data, size, path)
        installer_payloads(r, data, kind, ctx, depth, truncated)
    elif kind == 'zip':
        src = open_shared(path) if path else io.BytesIO(bytes(data))
        with src:
            analyze_zip(r, src, name, ctx, depth)
    elif kind in ('gz', 'bz2', 'xz'):
        analyze_stream(r, data, kind, name, ctx, depth, path)
    elif kind == 'tar':
        src = open_shared(path) if path else io.BytesIO(bytes(data))
        with src:
            analyze_tar(r, src, ctx, depth, partial=truncated)
    elif kind == 'asar':
        analyze_asar(r, data, size, ctx, depth)
    elif kind == 'iso':
        analyze_iso(r, data, ctx, depth, truncated)
    elif kind in ('7z', 'rar', 'cab') and path and os.path.isfile(TAR_EXE):
        analyze_libarchive(r, path, kind, ctx, depth)
    elif kind in ('7z', 'rar', 'cab'):
        r['details']['note'] = (f'{kind.upper()} inside another archive is not opened; Ellis checks it once you extract it'
                                if not path or IS_WINDOWS else
                                f'{kind.upper()} contents need bsdtar (on Linux, install libarchive-tools)')
        add(r, 10, f'contains a {kind.upper()} archive that could not be checked from here')
        _incomplete(r, f'{kind.upper()} contents were not checked')
    elif kind == 'disk':
        analyze_disk(r, data, ctx, depth, truncated)
    elif kind == 'rawdisk':
        analyze_disk(r, data, ctx, depth, truncated, raw=True)
    elif kind == 'rtf':
        analyze_rtf(r, data, ctx, depth)
    elif kind == 'eml':
        analyze_eml(r, data, ctx, depth)
    elif kind == 'lnk':
        analyze_lnk(r, data)
    elif kind == 'ole':
        analyze_ole(r, data, name)
        if ext_of(name) in ('msi', 'msp'):
            installer_payloads(r, data, kind, ctx, depth, truncated)
    elif kind == 'pdf':
        analyze_pdf(r, data)
    elif kind == 'onenote':
        analyze_onenote(r, data)
    elif kind == 'chm':
        analyze_chm(r, data)
    elif kind == 'web':
        analyze_web(r, data, name)
    elif kind in ('script', 'urlfile'):
        analyze_script(r, data, name)
    elif kind == 'class':
        b = bytes(data[:4 * MB]).lower()
        for pts, text, needles, need, hard in JAR_RULES:
            if sum(1 for x in needles if x in b) >= need:
                add(r, pts, text, hard)
    elif ext in ('txt', 'md', 'log') and size < 4 * MB:
        t = get_text(data, 1 * MB)
        if rule_hit(CLICKFIX_RULE, t):    # ClickFix instructions saved as text
            add(r, 20, 'text tells you to paste a command into Win+R or a terminal (ClickFix scam)')
    if ext in LAUNCHER and kind not in ('pe', 'zip'):
        analyze_launcher_file(r, data, ext)
    # Windows runs a script by its extension whatever its first bytes are, so a script that starts like a PDF or an
    # archive is still read as a script.
    if ext in DRESSED_EXT and kind not in ('script', 'urlfile', 'web'):
        add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
        (analyze_web if ext in WEB else analyze_script)(r, data, name)
    # The same for a shortcut and for zip-based files (.zip, .jar, Office): Windows, Java and unzip tools go by the
    # name or by the end of the file, not by the first bytes.
    if ext == 'lnk' and kind != 'lnk':
        add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
        analyze_lnk(r, data)
    if ext in ZIP_EXT and kind not in ('zip', 'pe', 'gz', 'bz2', 'xz', 'tar', 'iso', '7z', 'rar', 'cab', 'ole'):
        if zip_end_record(data):
            add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
            src = open_shared(path) if path else io.BytesIO(bytes(data))
            with src:
                analyze_zip(r, src, name, ctx, depth)
        elif ext in ('zip', 'jar'):
            add(r, 10, f'.{ext} file that is not a readable archive')
            _incomplete(r, 'the archive could not be opened, so its contents were not checked')
    # A disk image is mounted by its name and found by the mark at its end, and Word reads RTF by its first
    # characters, so one that also starts like (or is named as) another kind of file is still opened.
    if ext in ('vhd', 'vhdx') and kind != 'disk':
        if diskimage.is_image(data):
            add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
            analyze_disk(r, data, ctx, depth, truncated)
        elif truncated:
            incomplete(r, f'only the first {human(len(data))} of this disk image was read, so its contents were not checked')
    if kind not in ('rtf', 'pe') and rtf_start(data[:64]):
        analyze_rtf(r, data, ctx, depth)
    # These kinds are read up to a fixed size. Anything beyond it was not checked, and the result says so.
    cap = READ_CAPS.get('script' if ext in DRESSED_EXT and ext not in WEB else kind)
    if cap and (size > cap or (truncated and kind != 'pe')):
        incomplete(r, f'only the first {human(cap)} of this file was read')
    elif kind == 'pe' and truncated:            # inside an archive: no look at the end of it, where a payload would be
        incomplete(r, f'only the first {human(len(data))} of this program was read')
    # YARA named-rule detections (optional layer; hard points, so a valid signature
    # cannot hide them). No-op when yara-python is not installed.
    try:
        import yararules
        _ys = {}
        _ym = yararules.scan(data, name, _ys)
        if _ys.get('error'):
            r['incomplete'] = True
            r['details']['named rules'] = 'could not finish on this file'
        for _y in _ym:
            if _y.get('overlaps') and any(t == _y['overlaps'] for p, t, h in r['reasons']):
                r['details']['also matched'] = _y['rule']    # same finding as an Ellis check: not counted twice
                continue
            add(r, _y['points'], 'matches rule ' + _y['rule'] + ' (' + _y['desc'] + ')', hard=True)
    except Exception:
        pass


def scanner_failed(r, e):
    """The scanner itself stumbled over this file. That says nothing good about the file: 'crashed' tells Gatekeeper to
    ask instead of letting the program go."""
    r['error'], r['crashed'] = f'scanner error: {e.__class__.__name__}: {str(e)[:120]}', True
    incomplete(r, 'Ellis could not finish checking this file')


def analyze_file(path, ctx=None):
    """Static analysis of one file on disk (no signature/Defender/online yet)."""
    ctx = ctx or new_ctx()
    r = new_result(path)
    try:
        st = os.stat(path)
    except OSError as e:
        r['error'] = f'cannot open ({e.strerror})'
        return r
    r['size'] = size = st.st_size
    attrs = getattr(st, 'st_file_attributes', 0)
    if attrs & 0x440000:            # cloud-only placeholder (OneDrive etc.)
        r['kind'] = 'cloud'
        r['details']['note'] = 'online-only file (not on this PC) - skipped'
        return r
    try:
        with open_shared(path) as f:
            if size == 0:
                r['kind'] = 'empty'
            else:
                m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                try:
                    kind = sniff(m, path)
                    if kind != 'other' or ext_of(path) in INTERESTING_EXT or size <= 256 * MB:
                        hc = cache_get(path, st, 'h')
                        if hc and len(hc) == 3:
                            r['sha256'], r['sha1'], r['md5'] = hc
                        else:
                            k0 = _cache_key(st, path)           # before reading: see cache_put
                            hash_all(r, m)
                            cache_put(path, st, 'h', [r['sha256'], r['sha1'], r['md5']], k0)
                    analyze_blob(r, os.path.basename(path), m, ctx, 0, path=path, size=size, kind=kind)
                finally:
                    m.close()
                if r.get('engine') == 'Electron':
                    electron_checks(r, path, ctx)
    except PermissionError:
        r['error'] = 'in use, or your Windows account may not read it'
    except FileNotFoundError:
        r['error'] = 'the file disappeared while being scanned (possibly removed by your antivirus)'
    except OSError as e:
        r['error'] = str(e)[:200]
    except ValueError as e:
        scanner_failed(r, e)
    if attrs & 0x2 and (r['kind'] in ('pe', 'script', 'lnk') or ext_of(path) in DANGEROUS):
        add(r, 8, 'is a hidden file')
    location_checks(r, path)
    motw_checks(r, path)
    if not r['error']:
        stream_checks(r, path, ctx)
    ioc_checks(r, path)
    return r


# ----------------------------------------------------------------------------- signatures, Defender, online reputation
SIG_PS = r'''
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$paths = Get-Content -Raw -Encoding UTF8 -LiteralPath $args[0] | ConvertFrom-Json
$out = foreach ($p in $paths) {
  try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $n = ''; if ($s.SignerCertificate) { $n = $s.SignerCertificate.Subject }
        [pscustomobject]@{p = $p; s = [string]$s.Status; n = $n; t = [string]$s.SignatureType} }
  catch { [pscustomobject]@{p = $p; s = 'Error'; n = ''; t = ''} }
}
ConvertTo-Json -Compress -InputObject @($out)
'''


def run_ps_file(script, args=(), timeout=600):
    """Runs a PowerShell script hidden and returns what it printed. The script goes in from memory (elevate.py), not
    as a .ps1 file in %TEMP% that another program could swap while it runs. Raises TimeoutExpired like subprocess."""
    rc, out, _ = V.run_ps_hidden(script, args, timeout=timeout, flags=NOWIN)
    if rc is None:
        raise subprocess.TimeoutExpired('powershell.exe', timeout)
    return out.decode('utf-8', 'replace')


def check_signatures(paths):
    """{path: (status, signer, type, flags)}. Uses the per-file cache, then WinVerifyTrust in-process (offline,
    cache-only revocation); PowerShell's Get-AuthenticodeSignature only if that is unavailable. flags is described in
    wintrust.py; None means "not known" (the PowerShell fallback). A file that changed while its signature was being
    checked gets no answer at all."""
    res, todo = {}, []
    now = time.time()
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        c = cache_get(p, st, 's')
        if c and len(c) == 5 and now - c[3] < SIG_CACHE_DAYS * 86400:
            res[p] = (c[0], c[1], c[2], c[4])
        else:
            todo.append((p, st))
    if not IS_WINDOWS:
        return res                                  # no verdict at all, rather than a false "untrusted certificate"
    if WT is not None:
        for p, st in todo:
            k0 = _cache_key(st, p)
            v = WT.verify(p)
            try:
                if _cache_key(os.stat(p), p) != k0:
                    continue                        # not the file that was there a moment ago: no verdict, no cache
            except OSError:
                continue
            res[p] = v
            if v[0] != 'UnknownError':
                cache_put(p, st, 's', [v[0], v[1], v[2], now, v[3]], k0)
        return res
    return dict(res, **{p: v + (None,) for p, v in _ps_signatures([p for p, _ in todo]).items()})


def _ps_signatures(paths):
    res = {}
    paths = list(paths)
    for i in range(0, len(paths), 300):
        chunk = paths[i:i + 300]
        fd, jp = tempfile.mkstemp(suffix='.json', prefix='ellis_')
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(chunk, f)
        try:
            out = run_ps_file(SIG_PS, [jp], timeout=120 + 2 * len(chunk))
            j = json.loads(out[out.find('['):]) if '[' in out else []
            if isinstance(j, dict):
                j = [j]
            for x in j:
                cn = re.search(r'CN=(?:"([^"]+)"|([^,]+))', x.get('n') or '')
                res[x['p']] = (x.get('s', ''), (cn.group(1) or cn.group(2)).strip() if cn else '', x.get('t', ''))
        except Exception:
            pass
        finally:
            try:
                os.remove(jp)
            except OSError:
                pass
    return res


SYSTEM_IMPOSTER = 'uses the name of a Windows system program'
WINDOWS_SIGNERS = {'Microsoft Windows', 'Microsoft Windows Publisher', 'Microsoft Corporation'}


def apply_signature(r, st, cn, typ='', flags=None):
    """flags: see wintrust.py ('r' revocation checked, 'm' chain ends in a Microsoft root); None = not known, which
    is treated as checked (the PowerShell fallback, which has no way to tell)."""
    r['sig_status'], r['signer'] = st, cn
    prog = r['kind'] in ('pe', 'ole')
    if st == 'Valid':
        r['signed_valid'] = True
        revoc_ok = flags is None or 'r' in flags
        # The name on a certificate is whatever its issuer wrote. For Microsoft's names the chain must also end in a
        # Microsoft root, which Windows checks by the root's key and no added root certificate can imitate.
        ms_name = (cn or '').lower().startswith('microsoft')
        fake_ms = ms_name and flags is not None and 'm' not in flags
        if fake_ms:
            add(r, 40, f'signed in the name "{cn}" with a certificate that does not come from Microsoft', True)
        trust = revoc_ok and not fake_ms
        if trust and (cn or '').lower() in BROWSER_SIGNERS.get((r.get('name') or '').lower(), ()):
            r['reasons'] = [x for x in r['reasons'] if not x[1].startswith(BROWSER_IMPOSTER)]   # the real browser
        orig = (r.get('original_name') or '').lower()
        if trust and cn in WINDOWS_SIGNERS and orig and (r.get('name') or '').lower() in (orig, orig.removesuffix('.mui')):
            # A copy of the real Windows program: Microsoft's signature is intact AND the name it was built with is
            # the name it has now. A different Microsoft-signed program renamed to svchost.exe keeps the reason.
            r['reasons'] = [x for x in r['reasons'] if not x[1].startswith(SYSTEM_IMPOSTER)]
        r['details']['signed by'] = cn + (' (Windows catalog)' if typ == 'Catalog' else '')
        r['trusted_signer'] = trust and trusted_signer(cn)
        r['sig_discount'] = trust
        if trust:
            add(r, -25 if r['trusted_signer'] else -15, f'digitally signed by {cn}')
        elif not revoc_ok:
            # Valid as far as this PC can tell, but no revocation list for it is cached here, so a certificate
            # that was stolen and has since been withdrawn would look the same. Shown, but it lowers nothing.
            r['details']['signed by'] += ' - could not check whether this certificate has been withdrawn'

    elif st == 'HashMismatch':
        add(r, 45, 'its digital signature is broken - the file was changed after it was signed', True)
    elif st in ('NotTrusted', 'UnknownError') and prog:
        add(r, 15, 'signed with a certificate Windows does not trust (self-made, expired or revoked)')
    elif st == 'NotSigned' and prog:
        add(r, 5, 'not digitally signed')
        if r['downloaded']:
            add(r, 10, 'downloaded from the internet without a digital signature')
    comp = (r.get('company') or '').lower()
    if comp and st != 'Valid' and not r.get('no_code'):
        for b in ('microsoft', 'google', 'nvidia', 'adobe', 'apple', 'intel', 'valve', 'discord', 'mozilla', 'g.skill'):
            if b in comp:
                add(r, 25, f'claims to be made by "{r["company"]}" but has no valid signature')
                break


def find_mpcmdrun():
    cands = []
    plat = os.path.join(os.environ.get('ProgramData', r'C:\ProgramData'), r'Microsoft\Windows Defender\Platform')
    try:
        cands += sorted((os.path.join(plat, d, 'MpCmdRun.exe') for d in os.listdir(plat)), reverse=True)
    except OSError:
        pass
    cands.append(os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), r'Windows Defender\MpCmdRun.exe'))
    return next((c for c in cands if os.path.isfile(c)), None)


DEFENDER_CACHE_HOURS = 24


def defender_scan_cached(path):
    """defender_scan, but a 'clean' answer for an unchanged file is reused for a day (Defender's definitions update
    about daily). Threats and errors are never cached, so anything flagged is checked again every time."""
    try:
        st = os.stat(path)
    except OSError:
        return defender_scan(path)
    c = cache_get(path, st, 'd')
    if c and len(c) == 2 and c[0] == 'clean' and time.time() - c[1] < DEFENDER_CACHE_HOURS * 3600:
        return ('clean', [])
    k0 = _cache_key(st, path)
    status, names = defender_scan(path)
    if status == 'clean':
        cache_put(path, st, 'd', ['clean', time.time()], k0)
    return status, names


def defender_scan(path):
    exe = find_mpcmdrun()
    if not exe:
        return ('error', ['Defender command-line tool not found'])
    try:
        p = subprocess.run([exe, '-Scan', '-ScanType', '3', '-File', path, '-DisableRemediation'],
                           capture_output=True, text=True, timeout=900, creationflags=NOWIN)
    except Exception as e:
        return ('error', [str(e)[:100]])
    return defender_answer(p.returncode, (p.stdout or '') + (p.stderr or ''))


def defender_answer(code, out):
    """What a finished Defender scan said. Exit code 2 means "a threat was found" but also "the scan failed" (the
    file was gone or locked, Defender was busy): only output that names a threat or counts one is a detection.
    Before 2026-12-14 every code 2 counted, so a file deleted during its scan was reported as known malware."""
    names = [n.strip() for n in re.findall(r'Threat\s*:\s*(.+)', out)]
    found = re.search(r'found\s+(\d+)\s+threats?', out, re.I)
    if code == 2 and (names or found and int(found.group(1)) > 0):
        return ('threat', names or ['(unnamed threat)'])
    if code == 0:
        return ('clean', [])
    return ('error', [out.strip()[-160:]])


def http_json(url, headers=None, data=None, timeout=8):
    req = urllib.request.Request(url, data=data, headers=dict({'User-Agent': 'Ellis-scanner', 'Accept': 'application/json'},
                                                              **(headers or {})))
    try:
        with _open_same_host(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read(2 * MB).decode('utf-8', 'replace') or 'null')
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return 0, None


def _no_answer(r, who, status):
    """A lookup the user set up gave no answer. The file is not remembered as clean, so the next scan asks again."""
    r['not_asked'] = True
    r.setdefault('details', {})[who] = ('not asked: its limit of requests is reached' if status == 429 else
                         'not asked: it does not accept the key in Settings' if status in (401, 403) else
                         f'no answer (error {status})' if status else 'could not be reached')


def online_checks(r, settings):
    """Sends only the file's hashes, never the file."""
    if not r['sha256']:
        return
    st, j = http_json(f'https://hashlookup.circl.lu/lookup/sha256/{r["sha256"]}')
    if st == 200 and j:
        src = j.get('ProductName') or j.get('FileName') or 'public software database'
        # "Known" is not "safe": the database also lists remote-control and password tools. It never offsets a
        # definite finding.
        if not any(h and p > 0 for p, t, h in r['reasons']):
            add(r, -15, f'known file (CIRCL hashlookup: {str(src)[:60]})')
        else:
            r['details']['CIRCL hashlookup'] = f'listed ({str(src)[:60]})'

    try:
        p = subprocess.run([V.sys_exe('nslookup.exe'), '-type=TXT', f'{r["md5"]}.malware.hash.cymru.com'], capture_output=True,
                           text=True, timeout=10, creationflags=NOWIN)
        m = re.search(r'"(\d+) (\d+)"', p.stdout)
        if m and int(m.group(2)) >= 5:
            # This answer comes over ordinary DNS, which anyone on the network could fake. It still flags the file, but
            # on its own it never marks it as known malware, so it can't make Ellis quarantine anything by itself,
            # and its 60 points alone stop at High, never Critical.
            add(r, 60, f'reported as malware: {m.group(2)}% of antivirus engines detected it, according to Team Cymru', True)
    except Exception:
        pass
    vt = (settings.get('vt_key') or '').strip()
    if vt and r['kind'] in ('pe', 'script', 'lnk', 'zip', 'ole', 'pdf', 'iso', '7z', 'rar', 'onenote', 'web'):
        st, j = http_json(f'https://www.virustotal.com/api/v3/files/{r["sha256"]}', {'x-apikey': vt})
        if st == 200 and j:
            a = j.get('data', {}).get('attributes', {})
            s = a.get('last_analysis_stats', {})
            mal, tot = s.get('malicious', 0), sum(s.values()) or 1
            lab = (a.get('popular_threat_classification') or {}).get('suggested_threat_label', '')
            r['details']['VirusTotal'] = f'{mal}/{tot} engines flag it' + (f' ({lab})' if lab else '')
            if mal >= 5:
                r['known_malware'] = True
                add(r, 85, f'VirusTotal: {mal} of {tot} antivirus engines detect it{" as " + lab if lab else ""}', True)
            elif mal >= 2:
                add(r, 25, f'VirusTotal: {mal} of {tot} engines flag it')
            elif mal == 0 and tot > 40 and a.get('times_submitted', 0) > 3:
                add(r, -5, 'VirusTotal: no engine flags it')
        elif st != 404:                         # 404: it does not know the file
            _no_answer(r, 'VirusTotal', st)
    mb = (settings.get('mb_key') or '').strip()
    if mb:
        st, j = http_json('https://mb-api.abuse.ch/api/v1/', {'Auth-Key': mb},
                          urllib.parse.urlencode({'query': 'get_info', 'hash': r['sha256']}).encode())
        if st == 200 and j and j.get('query_status') == 'ok':
            sig = (j.get('data') or [{}])[0].get('signature') or 'malware'
            r['known_malware'] = True
            add(r, 90, f'listed in MalwareBazaar as {sig}', True)
        elif st != 200 or not j or j.get('query_status') not in ('hash_not_found', 'no_results'):
            _no_answer(r, 'MalwareBazaar', 403 if 'key' in str((j or {}).get('query_status')) else 0 if st == 200 else st)


# ----------------------------------------------------------------------------- batch scanning
SKIP_DIRS = {'$recycle.bin', 'system volume information', 'winsxs', '$windows.~bt', '$windows.~ws',
             'windowsapps', 'node_modules', '.git', '__pycache__', 'servicing', 'assembly', 'softwaredistribution'}
# A Full scan passes over only the folders that Windows itself owns. Folders that any program can make, such as
# "node_modules" or ".git", are gone through like any other: a skipped folder name is a hiding place.
FULL_SKIP_DIRS = SKIP_DIRS - {'node_modules', '.git', '__pycache__'}
BY_CONTENT = 'content'                          # iter_files(only_interesting=BY_CONTENT): also go by what a file starts with
_NOT_ON_DISK = 0x40000 | 0x400000               # fetched from the cloud when opened: never opened here


def _not_here(attrs):
    """Opening the file would fetch it from somewhere else. The "offline" mark alone does not say that: any program can
    set it on its own files. Storage systems that do move files away combine it with a reparse point."""
    return bool(attrs & _NOT_ON_DISK or attrs & 0x1000 and attrs & 0x400)


def _app_alias(entry):
    """An app alias (AppData\\Local\\Microsoft\\WindowsApps\\python.exe and the like): an empty file that only names the
    Store app Windows starts instead. It cannot be opened, and the app itself is checked where it is installed."""
    st = entry.stat(follow_symlinks=False)
    return getattr(st, 'st_reparse_tag', 0) == 0x8000001B and st.st_size == 0


def windows_owns(path):
    """Is this one of the folders a Full scan may pass over: not just by its name, but in the place Windows keeps it?"""
    p = os.path.normcase(plain(path))
    parent = os.path.dirname(p)
    if parent == os.path.dirname(parent):               # the top of a drive
        return os.path.basename(p) in ('$recycle.bin', 'system volume information', '$windows.~bt', '$windows.~ws')
    # the exact places: any program may write to Windows\\Temp, so not just any folder below Windows
    places = [(os.environ.get('SystemRoot'), ('winsxs', 'servicing', 'assembly', 'softwaredistribution', r'microsoft.net\assembly')),
              (os.environ.get('ProgramFiles'), ('windowsapps',))]
    return any(root and p == os.path.join(os.path.normcase(root), sub) for root, subs in places for sub in subs)


PROJECT_DIRS = SKIP_DIRS - FULL_SKIP_DIRS        # thousands of small files each: only passed over where a scan has to be quick


def passed_over(name, path, quick):
    """Does a scan leave this folder out? The ones Windows owns, judged by the place as well as the name: any program can
    make a folder with such a name. quick: a Quick scan and the folder watch also leave out PROJECT_DIRS; a Full scan
    and a scan of a folder the user picked do not."""
    name = name.lower()
    if name in PROJECT_DIRS:
        return quick
    return name in FULL_SKIP_DIRS and (not IS_WINDOWS or windows_owns(path))


def starts_like_program(path):
    """True when the file starts the way a Windows program or a shortcut does, whatever its name says. Reads 20 bytes."""
    try:
        with open(path, 'rb', buffering=0) as f:
            h = f.read(20)
    except OSError:
        return False
    return h[:2] == b'MZ' or h[:20] == LNK_MAGIC


LNK_MAGIC = b'L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F'


def iter_files(root, max_depth=99, only_interesting=False, skip_dirs=None, unread=None, picked=False):
    """The files under root. only_interesting=True keeps the file types that can carry an attack, judged by name.
    only_interesting=BY_CONTENT (a Full scan) also keeps any other file that starts like a program or a shortcut, so
    a program named "photo.jpg" is still checked, and it skips fewer folders. unread: a list that gets every folder
    that could not be opened. picked: the user chose this folder, so nothing in it is left out but Windows' own folders.
    skip_dirs: names to leave out instead of the usual ones."""
    by_content = only_interesting == BY_CONTENT
    if os.path.isfile(root):
        yield root
        return
    stack = [(root, 1)]
    qdir = QDIR.lower().rstrip(os.sep) + os.sep

    def whole(p):
        """Windows drops a dot or space at the end of a name unless the path is written this way; without it, such a
        file or folder is there but cannot be opened."""
        return '\\\\?\\' + p if IS_WINDOWS and p[-1:] in ' .' and p[1:3] == ':\\' else p
    while stack:
        d, depth = stack.pop()
        try:
            it = os.scandir(whole(d))
        except OSError:
            if unread is not None:
                unread.append(d)
            continue
        with it:
            for e in it:
                try:
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        if getattr(st, 'st_file_attributes', 0) & 0x400:
                            continue        # junction: don't follow
                        if depth < max_depth and not (e.path.lower() + os.sep).startswith(qdir) and not (
                                e.name.lower() in skip_dirs if skip_dirs is not None else
                                passed_over(e.name, e.path, not (by_content or picked))):
                            stack.append((e.path, depth + 1))
                    elif not e.is_file(follow_symlinks=False):
                        continue            # pipes, sockets and devices: opening a pipe would wait forever
                    elif _app_alias(e):
                        continue
                    elif not only_interesting or ext_of(e.name.rstrip(' .')) in INTERESTING_EXT:
                        yield whole(e.path)
                    elif by_content:
                        st = e.stat(follow_symlinks=False)
                        if _not_here(getattr(st, 'st_file_attributes', 0)):
                            continue
                        p = whole(e.path)
                        if st.st_size >= 64 and starts_like_program(p) or stream_hides_program(p):
                            yield p
                except OSError:
                    pass


_prevalence = None


def prevalence():
    global _prevalence
    if _prevalence is None:
        import spectre
        _prevalence = spectre.Prevalence(os.path.join(APP_DIR, 'prevalence.json'))
    return _prevalence


def spectre_check(r):
    """How new and how common this program is on this PC (spectre.py). Local only; a few soft points at most."""
    if r['kind'] != 'pe' or not r['sha256'] or '!' in r['path'] or r['error']:
        return
    try:
        import spectre
        first, places = prevalence().record(r['sha256'], r['path'])
        if places > 1:
            r['details']['copies on this PC'] = f'{places}' + ('+' if places >= spectre.MAX_PATHS else '')
        if r['signed_valid'] or not user_writable(r['path']):
            return
        made = os.stat(r['path']).st_ctime
        hit = spectre.judge(first, places, made, time.time())
        if hit:
            add(r, *hit)
    except Exception:
        pass             # a bonus signal: never let it stop the scan


def scan_files(files, settings, progress=None, cancel=None, total=None, batch=40):
    """Yields finished results. `files` is any iterable of paths."""
    batch_items = []
    done = 0
    gen = verdict_gen(settings)
    stats, keys = {}, {}

    def flush(items):
        fresh = [r for r in items if not r.get('_cached')]
        sig_paths = [r['path'] for r in fresh if r['kind'] in ('pe', 'ole') or ext_of(r['path']) in ('ps1', 'msi', 'msix', 'appx')]
        sigs = check_signatures(sig_paths) if sig_paths else {}
        for r in items:
            if r.pop('_cached', False):
                apply_allow(r)
                continue
            # The content was read a moment ago and the signature is checked by path afterwards. Both must be about
            # the same, unchanged file: otherwise a harmful file could be read, then replaced with a signed one before
            # the signature check, and the two answers merged. The key was taken before the file was read.
            k0 = keys.pop(r['path'], None)
            same = True
            if k0 is not None and not r['error'] and r['kind'] != 'cloud':
                try:
                    same = _cache_key(os.stat(r['path']), r['path']) == k0
                except OSError:
                    same = False
            if not same:
                incomplete(r, 'this file changed while it was being checked - scan it again')
            elif r['path'] in sigs:
                apply_signature(r, *sigs[r['path']])
            if settings.get('prevalence'):
                spectre_check(r)
            finalize(r)
            risky_kind = r['kind'] not in ('other', 'empty', 'cloud', '?')
            # A file named like a program whose content Ellis does not recognise as one has had none of the program
            # checks. It is rare in a folder of ordinary files, so Defender is asked about it without further reason.
            odd_program = r['kind'] == 'other' and ext_of(r['path']) in EXEC
            if settings.get('defender', True) and not r['error'] and \
                    (odd_program or risky_kind and (r['score'] >= 20 or r['downloaded'] or (total or 99) <= 5)):
                status, names = defender_scan_cached(r['path'])
                r['details']['Microsoft Defender'] = {'threat': 'DETECTED ' + ', '.join(names), 'clean': 'nothing found',
                                                      'error': 'could not run (' + (names[0] if names else '') + ')'}[status]
                if status == 'threat':
                    r['known_malware'] = True
                    add(r, 90, 'Microsoft Defender identifies it as ' + ', '.join(names), True)
            if settings.get('online') and risky_kind and r['sha256']:
                online_checks(r, settings)
            finalize(r)
            apply_allow(r)
            remember_clean(r, stats.pop(r['path'], None), gen, k0)
        return items

    for p in files:
        if cancel and cancel.is_set():
            break
        ctx = new_ctx()
        ctx['cancel'] = cancel
        ctx['aegis'] = bool(settings.get('aegis', True))
        st = None
        try:
            r, st = clean_result_cached(p, gen)
            if r is None:
                stats[p] = st
                keys[p] = _cache_key(st, p) if st is not None else None
                r = analyze_file(p, ctx)
        except (RecursionError, MemoryError) as e:
            r = new_result(p)                   # nested or expanded so far the scanner ran out: never "low risk"
            r['error'], r['crashed'] = f'scanner error: {e.__class__.__name__}', True
            bomb(r, 'nests or expands so far that the scanner had to stop')
        except Exception as e:
            r = new_result(p)
            scanner_failed(r, e)
            if st is not None:                      # (worked out before the check began, for the allow list)
                r['sha256'], r['sha1'], r['md5'] = cache_get(p, st, 'h') or ('', '', '')
        batch_items.append(r)
        done += 1
        if progress:
            progress(done, total, p)
        if len(batch_items) >= batch:
            yield from flush(batch_items)
            batch_items = []
            if done % 2000 < batch:
                cache_save()
    if batch_items:
        yield from flush(batch_items)
    cache_save()
    if _prevalence is not None:
        _prevalence.save(force=True)


def report(r):
    L = [f"{r['verdict']}  -  risk {r['level'].upper()} ({r['score']}/100)", r['path'], '']
    if r['error']:
        L += ['Note: ' + r['error'], '']
    L.append(f"{'size':>18}: {human(r['size'])}")
    L.append(f"{'type':>18}: {r['kind']}")
    for k, v in r['details'].items():
        L.append(f'{k:>18}: {v}')
    L += ['', 'Why:']
    rs = sorted(r['reasons'], key=lambda x: -abs(x[0]))
    if not rs:
        L.append('   nothing suspicious found')
    for p, t, h in rs:
        L.append(f'  {p:+4d}  {t}')
    if r['members']:
        L += ['', 'Inside the archive (riskiest first):']
        for m in r['members'][:25]:
            L.append(f"  [{m['level'].upper():8}] {m['score']:3d}  {m['name'][:90]}")
            for w in m['why'][:2]:
                L.append(f'                 - {w}')
    if r['sha256']:
        L += ['', f'SHA-256: {r["sha256"]}', f'SHA-1:   {r["sha1"]}', f'MD5:     {r["md5"]}']
    return '\n'.join(L)


# ----------------------------------------------------------------------------- check a link (offline)
SHORTENERS = ('bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'rb.gy', 'goo.su', 'ow.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly')
LINK_DANGEROUS_EXT = ('exe', 'scr', 'msi', 'msix', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'lnk',
                      'iso', 'img', 'vhd', 'zip', 'rar', '7z', 'jar', 'apk', 'dll', 'cpl', 'reg', 'url', 'appx')


def check_link(url):
    """Judges a web address without visiting it or sending it anywhere."""
    url = (url or '').strip().strip('<>"\'')
    if not url or len(url) > 4096:
        return {'ok': False, 'error': 'Paste a web address to check.'}
    if not re.match(r'(?i)^[a-z][a-z0-9+.-]*://', url):
        url = 'http://' + url
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or '').lower()
    except ValueError:
        host = ''
    if not host or '.' not in host and not re.fullmatch(r'[\d.]+', host):
        return {'ok': False, 'error': "That doesn't look like a web address."}
    r = new_result('link')
    judge_url(r, url, 'leads to', exec_like=True)
    if parts.scheme.lower() not in ('http', 'https'):
        add(r, 20, f'uses "{parts.scheme}:", not a normal web link')
    if '@' in parts.netloc:
        add(r, 30, 'hides the real address after an "@" (the part before it is ignored)', True)
    if any(lbl.startswith('xn--') for lbl in host.split('.')):
        try:
            shown = host.encode('ascii').decode('idna')
        except Exception:
            shown = host
        add(r, 25, f'uses look-alike letters from other alphabets ("{shown}")')
    if host in SHORTENERS:
        add(r, 8, 'is a short link: the real destination is hidden until you open it')
    if host.count('.') >= 4:
        add(r, 10, 'has an unusually long chain of sub-domains, a trick to push the real site name out of view')
    ext = ext_of(parts.path or '')
    if ext in LINK_DANGEROUS_EXT:
        add(r, 15, f'downloads a .{ext} file straight away')
    if parts.scheme.lower() == 'http':
        add(r, 3, 'is not encrypted (http instead of https)')
    finalize(r)
    return {'ok': True, 'url': url, 'host': host, 'level': r['level'], 'score': r['score'],
            'known_bad': r['known_malware'], 'reasons': sorted(r['reasons'], key=lambda x: -x[0]),
            'lists': intel_status()}
