# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis scanning engine.

Judges files by reading them. It never runs, opens with an app, or extracts anything to disk.
Every analyser adds (points, reason) pairs; finalize() turns them into a 0-100 score and a
Low / Medium / High / Critical level.
"""
import base64, copy, os, re, io, sys, math, mmap, json, time, zlib, struct, bisect, shutil, hashlib, zipfile, bz2, lzma, tarfile
import collections, http.client, itertools, ipaddress, subprocess, datetime, tempfile, threading, unicodedata, urllib.request, urllib.parse
from array import array
from concurrent.futures import ThreadPoolExecutor, wait
import elevate as V
import diskimage
import pypack
import seal
import officeways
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
# Script types that need a program Windows does not come with (Node, a game's Lua, AutoIt, AutoHotkey), which malware
# brings along. Read like any script, but not "dangerous" types: game, mod and tool folders are full of them.
SCRIPT_MORE = set('cjs lua au3 ahk'.split())
# Text files that hold commands for another program: scheduled tasks, builds, style sheets, packages and editors
HANDS_OVER = set('wsb user plist xml provxml csproj vbproj fsproj vcxproj proj targets props xsl xslt ps1xml msc json code-workspace '
                 'ts mts cts php rb pl gradle groovy sh bash cdxml xaml jsonc'.split())
# The same kinds of script in compiled form, which Ellis cannot read, or only in part (see unread_code)
SCRIPT_COMPILED = set('a3x pyc jsc'.split())
# Text files that open in a Windows tool and can make it run or fetch something. They are read by their own small
# rules (analyze_launcher_file); they are not "dangerous" types, because an ordinary one is harmless.
LAUNCHER = set('msc rdp iqy slk application appref-ms jnlp theme diagcab xbap udl wcx osdx '
               'oqy dqy rqy odc m3u m3u8 asx wax wvx wpl zpl pls xspf mst'.split())
PLAYLIST = set('m3u m3u8 asx wax wvx wpl zpl pls xspf'.split())
SHORTCUT = set('lnk url website'.split())
ARCHIVE = set('zip gz tgz bz2 tbz tbz2 xz txz tar 7z rar cab iso img ima vfd vhd vhdx one onepkg eml msg ics asar '
              'zst tzst lzma tlz cpio lzh lha pyz pyzw wim esd swm ppkg uue uu '
              'vsix oxt themepack deskthemepack xar'.split())
RAW_DISK_EXT = set('img ima vfd flp dd raw dsk bin'.split())       # names disk-copying tools give a bare disk
WEB = set('html htm shtml xhtml xht svg mht mhtml'.split())
OFFICE = set('doc docm docx dot dotm dotx xls xlsm xlsx xlsb xlt xltm xltx xlam ppt pptm pptx potm potx ppsm ppsx ppam '
             'rtf wbk wiz xla xlw pps pot ppa sldm sldx pub mpp mpt vsd vss vst vsdm vsdx vssm vstm '
             'odt ods odp odg odb ott ots otp otg fodt fods fodp fodg odm oth sxw sxc sxi sxd stw stc sti std '
             'mdb mde mda accdb accde accda accdr adp ade'.split())
DANGEROUS = EXEC | SCRIPT | SHORTCUT
LOADED = set('pkl pickle joblib dill blend keras'.split())        # saved Python objects and Blender scenes (see analyze_loaded)
INTERESTING_EXT = DANGEROUS | ARCHIVE | WEB | OFFICE | LAUNCHER | SCRIPT_MORE | LOADED | {'pdf', 'a3x'}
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
                     'propsys dpapi wsock32 vcruntime140 msvcp140'.split())
# Not Windows' own: many programs bring their own copy along, often unsigned. Used for side-loading too, so it still counts.
COMMON_LIBRARIES = {'libcurl', 'sqlite3'}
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


_iocs_note = {'told': None, 'new': None}         # a list that could not be used: said once per version of the file


def load_iocs(keep=None):
    """The entries of iocs.json: the starter list and what the user added. When the file cannot be used, the lists in
    `keep` stay in use, or else the built-in ones, and iocs_note() says why."""
    p = os.path.join(APP_DIR, 'iocs.json')
    if not os.path.exists(p):
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(DEFAULT_IOCS, f, indent=1)
    d, bad = DEFAULT_IOCS, False
    try:
        d = json.loads(seal.read_own(p, 1.0))
        bad = not isinstance(d, dict) or any(k in d and not isinstance(d[k], list) for k in DEFAULT_IOCS if k != '_note')
        if not bad:
            _iocs_note['told'] = None
    except OSError:
        if keep is not None:
            return dict(keep)                       # open in another program: the next threat scan reads it
        _iocs_problem(p, 'unread', 'Another program has the file iocs.json open, so Ellis could not read it. Files and '
                                   'sites you added to that list are not reported until Ellis has read it, at its next '
                                   'start or threat scan. The built-in list works.')
    except (ValueError, RecursionError):
        d, bad = None, True
    if bad:
        try:
            st = os.stat(p)
            version = (st.st_mtime_ns, st.st_size)
        except OSError:
            version = 'damaged'
        _iocs_problem(p, version, 'There is a mistake in the file iocs.json, where you can add known-bad files and sites '
                                  'of your own, so Ellis cannot use all of it. What you added there may not be reported '
                                  'until it is corrected: it must be JSON text, saved as UTF-8, with a list in [ ] for '
                                  'each kind. The built-in list works. Ellis did not change the file.')
        if not isinstance(d, dict):
            if keep is not None:
                return dict(keep)
            d = DEFAULT_IOCS
    return {k: set(str(x).lower() for x in (d.get(k, []) if isinstance(d.get(k, []), list) else (keep or DEFAULT_IOCS)[k]))
            - set(WITHDRAWN_IOCS.get(k, ()))
            for k in DEFAULT_IOCS if k != '_note'}


def _iocs_problem(path, version, text):
    if _iocs_note['told'] != (path, version):
        _iocs_note.update(told=(path, version), new=(path, text))


def iocs_note():
    """Why the user's own entries in iocs.json are not (all) in use, once; '' when there is nothing to say."""
    path, text = _iocs_note['new'] or ('', '')
    _iocs_note['new'] = None
    return text if path == os.path.join(APP_DIR, 'iocs.json') else ''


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
            state = seal.check(ALLOW_FILE, 2.0 if writing else 0.5)
            if state == seal.BUSY:              # not known yet whether it is still Ellis's own: asked again soon
                _allow['again'] = time.monotonic() + 3
                if writing:
                    raise OSError('another program has the allow list, its seal or the seal key open. Try again in a moment')
                return []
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
        seal.write_synced(tmp, data)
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
    """The entry that allows this file, or None. An entry for the file itself comes before one for its folder, whichever
    was added first: only the first kind also allows a file that is on a malware list (apply_allow)."""
    folder = None
    pl = os.path.normpath(plain(path)).lower()
    s = (sha256 or '').lower()
    for x in allow_items():
        xp = x['path'].lower()
        if x['kind'] == 'file':
            if x.get('sha256') and s and x['sha256'] == s:
                return x
            if not x.get('sha256') and xp == pl:
                return x
        elif folder is None and pl.startswith(xp.rstrip('\\') + '\\'):
            folder = x
    return folder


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


class Listed:
    """The entries of a threat list, or (named) entries with a name for each. A quarter of a million of them take 100 MB as
    Python texts, for as long as Ellis runs. Here each is 16 bytes of its fingerprint, in order, and is looked up in a few
    millionths of a second. That can only answer whether an entry is there, which is all Ellis asks."""
    def __init__(self, items=(), named=False):
        self.named = named
        self.replace(items or {})

    @staticmethod
    def _key(x):
        return hashlib.blake2b(str(x).encode('utf-8', 'surrogatepass'), digest_size=16).digest()

    def replace(self, items):
        """Puts these entries in the place of all others, in one step: whoever looks meanwhile sees the old ones or the new."""
        names = {}                          # name -> its number
        rows = sorted(self._key(x) + (names.setdefault(str(items[x]), len(names)).to_bytes(4, 'big') if self.named else b'') for x in items)
        first, number = array('Q', b''.join(r[:8] for r in rows)), array('I', [int.from_bytes(r[16:], 'big') for r in rows] if self.named else ())
        if sys.byteorder == 'little':
            first.byteswap()
        self._held = first, b''.join(r[8:16] for r in rows), number, list(names)

    def _find(self, x):
        first, rest, number, names = self._held
        k = self._key(x)
        n = int.from_bytes(k[:8], 'big')
        i = bisect.bisect_left(first, n)
        while i < len(first) and first[i] == n:
            if rest[i * 8:i * 8 + 8] == k[8:]:
                return True, names[number[i]] if number else None
            i += 1
        return False, None

    def __contains__(self, x):
        return self._find(x)[0]

    def get(self, x, default=None):
        there, name = self._find(x)
        return name if there else default

    def __len__(self):
        return len(self._held[0])

    def __eq__(self, other):                # with a set, or a dict of names
        return len(self) == len(other) and all(x in self and (not self.named or self.get(x) == other[x]) for x in other)


INTEL_DOMAINS, INTEL_C2, INTEL_FAMILY = Listed(), Listed(), Listed(named=True)
_FAMILY_RX = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()/+-]{0,47}')
INTEL_MIN_GAP = 10 * 60                  # abuse.ch regenerates the files every 5 minutes; never fetch more often
INTEL_HASHES, INTEL_URLS, INTEL_HOSTS = Listed(), Listed(), Listed()
_intel = {'meta': {}}
_intel_lock = threading.Lock()
BIG_PLATFORMS = ('github.com', 'githubusercontent.com', 'google.com', 'googleusercontent.com', 'dropbox.com',
                 'dropboxusercontent.com', 'discord.com', 'discordapp.com', 'discordapp.net', 'microsoft.com',
                 'onedrive.live.com', '1drv.ms', 'sharepoint.com', 'bitbucket.org', 'gitlab.com', 'mediafire.com',
                 'amazonaws.com', 'cloudfront.net', 'cdn.discordapp.com', 'telegram.org', 't.me', 'pastebin.com',
                 # malware keeps the address of its server in a profile or post on some of these; others carry
                 # everybody's uploads. One listed page says nothing about the rest of the site.
                 'steamcommunity.com', 'youtube.com', 'youtu.be', 'x.com', 'twitter.com', 'facebook.com',
                 'instagram.com', 'reddit.com', 'tiktok.com', 'linkedin.com', 'pinterest.com', 'vk.com', 'telegra.ph',
                 'archive.org', 'sourceforge.net', 'huggingface.co', 'codeberg.org', 'mega.nz')
# The same, but only the host itself: a name in front of it (bucket.storage.googleapis.com) is one customer's own place.
SHARED_HOSTS = ('storage.googleapis.com', 'firebasestorage.googleapis.com')
_BIG_ENDS = tuple('.' + b for b in BIG_PLATFORMS)         # one look for all of them: the lists hold 300,000 names
# Two platforms give every customer a name of their own as well: a CloudFront address, and at Amazon a storage bucket, a
# rented server, an API or a load balancer. Such a name counts when it is itself listed as a domain.
_ONE_CUSTOMER = re.compile(
    r'd[0-9a-z]+\.cloudfront\.net|(?:.+\.s3[a-z0-9-]*(?:\.[a-z0-9-]+){0,2}|ec2-[0-9-]+\.[a-z0-9-]+(?:\.compute)?|'
    r'[^.]+\.execute-api\.[a-z0-9-]+|[^.]+\.[a-z0-9-]+\.elb|[^.]+\.elb\.[a-z0-9-]+)\.amazonaws\.com')


def _intel_read():
    """The downloaded lists. OSError: the file is there but cannot be read now, so it must not count as empty. Changed
    by something other than Ellis: not used, kept under another name (an entry added there makes Ellis quarantine that
    file, and an entry taken out hides one)."""
    try:
        text = seal.read_own(INTEL_FILE, 1.0)
        state = seal.late_state(INTEL_FILE, 1.0)
        if state == seal.UNSEALED:
            seal.seal_now(INTEL_FILE)               # from a version that did not seal it: taken as it is, once
        elif state == seal.BUSY:
            raise OSError('another program has the threat list, its seal or the seal key open')
        elif state == seal.CHANGED:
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


def browser_address(url):
    """The address as browsers read it: in a web link, a backslash before the first "?" or "#" is a slash, so
    https://a.example\\.b.example/ opens a.example. Python's urlsplit takes all of that for the name of the site."""
    if not re.match(r'(?i)\s*https?:', url):
        return url
    end = min((i for i in (url.find('?'), url.find('#')) if i >= 0), default=len(url))
    return url[:end].replace('\\', '/') + url[end:]


def _ascii_label(label):
    """One part of a host name in the form browsers look up: "xn--..." when it has letters outside plain ASCII."""
    if label.isascii() or len(label) > 63:          # no real one is longer
        return label
    label = unicodedata.normalize('NFKC', ''.join(c.lower() for c in unicodedata.normalize('NFKC', label)))
    label = re.sub('[\u00ad\u200b-\u200d\u2060\ufeff\ufe00-\ufe0f]', '', label)       # drawn as nothing at all
    return label if label.isascii() else 'xn--' + label.encode('punycode', 'replace').decode('ascii')


def _dotted(name):
    """An IP address in the four numbers everybody knows. Browsers also open 3221225991, 0xc0.0.2.7, 0300.0.2.7 (octal)
    and 192.0.519 as 192.0.2.7: one to four numbers, of which the last fills all bytes that are left. Any other name
    comes back as it is."""
    parts = name.split('.')
    if len(parts) > 4 or not all(re.fullmatch(r'0[0-7]*|[1-9][0-9]*|0x[0-9a-f]*', p) for p in parts):
        return name
    nums = [int(p[2:] or '0', 16) if p[:2] == '0x' else int(p, 8 if p[0] == '0' else 10) for p in parts]
    rest = 5 - len(nums)                            # bytes in the last number
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** rest:
        return name
    return '.'.join(str(b) for b in (*nums[:-1], *nums[-1].to_bytes(rest, 'big')))


def site_name(host):
    """A link's host name the way browsers look it up, so that every spelling of one site compares as equal: lower
    case, %-signs decoded, letters of other alphabets in their xn-- form, IP addresses as four plain numbers, and
    without the final dot."""
    if len(host) > 1000:                            # not a name that can be looked up
        return host.lower()
    if '%' in host and ':' not in host:
        host = urllib.parse.unquote(host)
    if not host.isascii():                          # the first step turns some signs into a dot, so it comes before the split
        host = '.'.join(_ascii_label(x) for x in re.split('[.\u3002]', unicodedata.normalize('NFKC', host)))
    return _dotted(host.lower().removesuffix('.'))


def _host_of(u):
    try:
        return site_name(urllib.parse.urlsplit(browser_address(u)).hostname or '')
    except ValueError:
        return ''


def _big_platform(h):
    return h in SHARED_HOSTS or h in BIG_PLATFORMS or h.endswith(_BIG_ENDS)


def _intel_apply(d):
    """Puts these lists into use. Scans and real-time protection read them meanwhile, without a lock, so what is
    in both the old and the new list is never missing: each list is replaced in one step."""
    hosts = set()
    for u in d['urls']:
        h = _host_of(u)
        if h and not _big_platform(h):
            hosts.add(h)
    domains = {x for x in d.get('domains', {}) if not _big_platform(x) or _ONE_CUSTOMER.fullmatch(x)}
    for used, new in ((INTEL_FAMILY, d.get('family', {})), (INTEL_HASHES, d['sha256']), (INTEL_URLS, d['urls']),
                      (INTEL_HOSTS, hosts), (INTEL_DOMAINS, domains), (INTEL_C2, d.get('c2', {}))):
        used.replace(new)
    _intel['meta'] = dict(d['meta'])


def intel_reload():
    # intel_update() holds the lock through its downloads, which can take minutes. A scan must not stand still for that:
    # the lists already loaded stay in use, and the update puts the new ones into use itself.
    if _intel_lock.acquire(timeout=2):
        try:
            _intel_apply(_intel_read())
        except OSError:
            pass                                    # open in another program: the lists already loaded stay in use
        finally:
            _intel_lock.release()
    return len(INTEL_HASHES) + len(INTEL_URLS)


def intel_status():
    m = _intel['meta']
    return {'hashes': len(INTEL_HASHES), 'urls': len(INTEL_URLS), 'domains': len(INTEL_DOMAINS), 'c2': len(INTEL_C2),
            'updated': m.get('updated') or None,
            'checked': m.get('checked') or None, 'error': m.get('error') or '',
            'feeds': {k: {'ok': str(v.get('ok') or ''), 'error': str(v.get('error') or ''), 'part': v.get('part') is True}
                      for k, v in (m.get('feeds') or {}).items() if isinstance(v, dict)}}


_URL_DAY = re.compile(r'"\d{1,20}","(\d{4}-\d\d-\d\d)[ T"]')          # id and "dateadded", the first two columns of URLhaus
_URL_ON = re.compile(r'"https?://[^"]+","online"')


def _intel_rows(raw, kind, families=None, links=None):
    """The entries of a list. families gets the malware's name for a fingerprint; links gets, for a link, the day URLhaus
    added it and whether it still worked."""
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
    out, lines = set(), 0
    for line in raw.decode('utf-8-sig', 'replace').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        lines += 1
        if lines == 1 and line.startswith('<'):            # a web page: the links in it are not listed ones
            break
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
            # in a line with quotes only a closed one counts: a line that was cut off would give another, shorter address
            m = re.search(r'"(https?://[^"]+)"' if '"' in line else r'(https?://[^\s,"]+)', line)
            if m and len(m.group(1)) < 2048:
                out.add(u := m.group(1).strip().lower())
                if links is not None and (day := _URL_DAY.match(line)):
                    links[u] = day.group(1), bool(_URL_ON.search(line))
    if lines and not out:                                  # a list with nothing new has only comment lines
        raise ValueError('the answer was not a threat list')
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
        raw = read_steady(resp, 80 * MB + 1)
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
    if os.name != 'nt':
        _system_roots(ctx)
    return ctx


SYSTEM_ROOTS = ('/etc/ssl/cert.pem', '/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt',
                '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem', '/etc/ssl/ca-bundle.pem')


def _system_roots(ctx):
    """Linux and macOS: OpenSSL looks for the trusted roots where the computer that built it kept them. For the
    released ellis-scan that is the build computer, and on a Mac, Fedora or Arch nothing is there. Then the list this
    system keeps for its own programs is used. A place the user chose with SSL_CERT_FILE or SSL_CERT_DIR stands."""
    import ssl
    if os.environ.get('SSL_CERT_FILE') or os.environ.get('SSL_CERT_DIR'):
        return
    place = ssl.get_default_verify_paths()
    try:
        if place.cafile or place.capath and os.listdir(place.capath):
            return
    except OSError:
        pass
    for path in SYSTEM_ROOTS:
        try:
            ctx.load_verify_locations(cafile=path)
            return
        except OSError:                             # not there, or no certificates in it (ssl.SSLError is an OSError)
            continue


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


class CutOff(ValueError):
    """A download that ended early. data: what had come by then."""

    def __init__(self, data):
        super().__init__('the download was cut off')
        self.data = data


def _whole_lines(data):
    """The complete lines of a list that was cut off, b'' for one that is of no use in parts (a zipped one)."""
    return b'' if data[:2] == b'PK' else data[:data.rfind(b'\n') + 1]


SLOWEST = 64 * 1024, 120                # a connection that brings less than so many bytes in so many seconds is given up


def read_steady(resp, limit, clock=time.monotonic):
    """Up to `limit` bytes of an answer. The time limit of a connection starts anew with every byte that arrives, so one
    that only drips could hold up an update for days. IncompleteRead, with what did arrive, if it was cut off."""
    step = getattr(resp, 'read1', None)
    if step is None:
        return resp.read(limit)
    parts, n = [], 0
    since, had = clock(), 0
    try:
        while n < limit:
            b = step(min(65536, limit - n))
            if not b:
                break
            parts.append(b)
            n += len(b)
            if clock() - since > SLOWEST[1]:
                if n - had < SLOWEST[0]:
                    raise TimeoutError('the connection is too slow')
                since, had = clock(), n
    except http.client.IncompleteRead as ex:
        raise http.client.IncompleteRead(b''.join(parts) + (ex.partial or b'')) from None
    return b''.join(parts)


def _fetch(url, limit=120 * MB):
    # the abuse.ch list addresses carry the key, so a redirect is followed only on the same host
    req = urllib.request.Request(url, headers={'User-Agent': 'Ellis-scanner', 'Accept': 'text/csv, */*'})
    with _open_same_host(req, timeout=60) as resp:
        try:
            data = read_steady(resp, limit + 1)
        except http.client.IncompleteRead as ex:
            raise CutOff(ex.partial[:limit]) from None
        head = getattr(resp, 'headers', None) or {}
    if len(data) > limit:
        raise ValueError('download larger than expected')
    # read(n) does not complain when the connection ends early. (A chunked answer does, and its length does not count.)
    size = str(head.get('Content-Length') or '')
    if size.isdecimal() and int(size) != len(data) and not head.get('Transfer-Encoding'):
        raise CutOff(data)
    return data


MB_KEY_RX = re.compile(r'[A-Za-z0-9_-]{16,128}')         # what an abuse.ch key looks like


def intel_update(key, force=False):
    """Downloads the recent MalwareBazaar and URLhaus lists and merges them into the local threat list."""
    key = (key or '').strip()
    if not MB_KEY_RX.fullmatch(key):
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
        added, errs, part = {}, [], []
        fams, links = {}, {}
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
                f.update(ok=now, error='', part=name in part)
        for kind, url, name in INTEL_FEEDS:
            try:
                try:
                    raw = _fetch(url.format(key=urllib.parse.quote(key, safe='')))
                except CutOff as ex:            # the newest entries come first: what did arrive is worth having
                    raw = _whole_lines(ex.data)
                    if not _intel_rows(raw, kind):
                        raise
                    part.append(name)
                rows = _intel_rows(raw, kind, fams if kind == 'sha256' else None, links if kind == 'urls' else None)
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
                if x in links and links[x][0] <= today:
                    # Its real age, not the day this PC first heard of it. Otherwise a link that found no room comes back
                    # as a new one with the next update, and another falls out for it.
                    d[kind][x] = links[x][0]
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
            keep = sorted(((x in links and links[x][1], v, x) for x, v in d[k].items() if str(v) >= cutoff[k]), reverse=True)
            d[k] = {x: v for _, v, x in keep[:INTEL_MAX[k]]}        # (no room for all: links that still work first)
        live = set(d['sha256']) | set(d['domains']) | set(d['c2'])
        d['family'] = {x: f for x, f in d['family'].items() if x in live}
        d['meta'].update(checked=now, error='; '.join(errs))
        if added:
            d['meta'].update(updated=now, fetched_ts=time.time())
        tmp = INTEL_FILE + '.tmp'
        data = json.dumps(d, separators=(',', ':')).encode('utf-8')
        try:
            seal.write_synced(tmp, data)
            seal.about_to_write(INTEL_FILE, data)
            os.replace(tmp, INTEL_FILE)
        except OSError:
            # Used all the same, and "checked" counts, so the next try is hours away and not two minutes.
            errs.append('The lists could not be saved: the disk may be full, or another program has the file open. '
                        'Ellis will download them again later')
            d['meta']['error'] = '; '.join(errs)
            try:
                os.remove(tmp)
            except OSError:
                pass
            _intel_apply(d)
            return dict(intel_status(), ok=False, error=d['meta']['error'])
        _intel_apply(d)
        if not added:
            return dict(intel_status(), ok=False, error='; '.join(errs) or 'nothing downloaded')
        return dict(intel_status(), ok=True, skipped=False, added=added, warnings=errs, part=part)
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


_CONTAINER = re.compile(r'[a-z]:\\programdata\\microsoft\\windows\\containers\\layers\\[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\\files\\windows\\'
                        r'(?:(?:system32(?:\\drivers)?|syswow64)\\|winsxs\\[^\\/]{1,200}\\(?:[rfn]\\)?)[^\\/:]{1,200}')


def of_a_container(path):
    """Is this one of the programs in the copy of Windows that Windows keeps for Windows Sandbox and containers? Only administrators can write to
    ProgramData\\Microsoft, and only on the drive of Windows. Left out are the folders in that copy that users may write to (Temp, spool)."""
    import elevate
    p = plain(path or '').lower()
    return IS_WINDOWS and p[:2] == elevate.windows_dir()[:2].lower() and _CONTAINER.fullmatch(p) is not None


def entropy(b):
    n = len(b)
    if not n:
        return 0.0
    e = 0.0
    try:
        from aegis import tally         # one pass over the bytes (three times faster than counting each value)
    except Exception:
        tally = collections.Counter
    seen = tally(b)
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
STR_FAR = 256 * MB              # and up to here a piece at a time; past it the result says the text was not all checked


def far_hits(m, start, end, needles):
    """Which of the needles (lower-case bytes) occur between start and end, in ASCII or UTF-16. Reads 16 MB at a
    time with an overlap, so a program of any size is searched without being copied whole."""
    found, left, pos = set(), set(needles), start
    while pos < end and left:
        piece = bytes(m[max(start, pos - 512):min(end, pos + 16 * MB)]).lower()
        new = words_in(piece, needles if len(piece) >= ONE_PASS else left)
        found |= new
        left -= new
        pos += 16 * MB
    return found


ONE_PASS = 64 * KB              # from this size on, all words are looked for in one pass


def words_in(blob, needles, wide=True):
    """Which of the needles (lower-case bytes) occur in blob (already lower-cased), in ASCII or (wide) UTF-16. One search for each
    needle took half of the time of a large program."""
    needles, found = frozenset(needles), set()
    if len(blob) >= ONE_PASS:
        easy = frozenset(n for n in needles if len(n) >= 4 and n.isascii())
        try:
            import yararules
            got = yararules.words_in(blob, easy, wide) if len(easy) > 1 else None
        except Exception:
            got = None
        if got is not None:
            found, needles = got, needles - easy
    wide = wide and b'\x00' in blob
    return found | {n for n in needles if n in blob or wide and u16_variant(n) in blob}


def contains_any(blob, needles, found=None):
    """needles are lower-case bytes; blob already lower-cased. Checks ASCII and UTF-16 forms. `found`: what words_in() said
    about this blob, for a list that these needles are part of."""
    if found is not None:
        return [n.decode('latin1') for n in needles if n in found]
    hits = []
    wide = b'\x00' in blob          # speed only: every UTF-16 form has a zero byte, so text without one has none
    for n in needles:
        if n in blob or wide and u16_variant(n) in blob:
            hits.append(n.decode('latin1'))
    return hits


NOTHING_FOUND = 'No threats found'


def new_result(path, size=0):
    return {'path': path, 'name': os.path.basename(path.replace('!', '\\')), 'size': size, 'kind': '?',
            'reasons': [], 'details': {}, 'members': [], 'sha256': '', 'sha1': '', 'md5': '',
            'bomb': False, 'known_malware': False, 'pup': False, 'signed_valid': False, 'signer': '', 'sig_status': '',
            'downloaded': False, 'error': '', 'score': 0, 'level': 'low', 'verdict': '', 'company': '',
            'incomplete': False}


def file_result(path, size=0):
    """new_result for a file on disk. Its name may hold a '!' of its own; only inside an archive does '!' part the
    archive from what is in it."""
    r = new_result(path, size)
    r['name'] = os.path.basename(path)
    return r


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


def incomplete(r, text, pts=8):
    """A limit stopped Ellis before it had checked everything inside. The result then never reads 'No threats found'
    and is never remembered as clean, so a file cannot hide behind the limits. Every gap is listed, but together they
    add 8 points once: a large harmless archive easily has two or three, and that alone must not make it Medium.
    pts: LARGE when only the size of a program was too much, as with the 180 MB of every Electron app."""
    r['incomplete'] = True
    given = r.get('gap_scored') or 0
    add(r, max(pts - given, 0), text)
    r['gap_scored'] = max(pts, given)


LARGE = 4


def cut_short(r, text):
    """A reader that stops at a fixed size, by design, says so: the result is marked as not fully checked (finalize), with
    no points, and an archive that holds such a file gets none for it either (merge_members). For limits that only a very
    large file of its kind reaches; where a file was made to get past Ellis, incomplete() is the one with points."""
    if text not in r.setdefault('cut_short', []):
        r['cut_short'].append(text)


def bomb(r, text):
    r['bomb'] = True
    add(r, 50, 'ZIP BOMB: ' + text, True)


def new_ctx(budget=1 * GB, seconds=90):
    return {'budget': budget, 'deadline': time.time() + seconds, 'cancel': None}


def ctx_expired(ctx):
    return ctx['budget'] <= 0 or time.time() > ctx['deadline'] or (ctx.get('cancel') and ctx['cancel'].is_set())


def out_of_time(ctx):
    """The time for this file is up, or Stop was pressed. (Not the size budget: what was read already is checked.)"""
    return ctx is not None and bool(time.time() > ctx['deadline'] or ctx.get('cancel') and ctx['cancel'].is_set())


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


def not_covered(r, before):
    """The reasons added since `before` (a copy of r['reasons']) are about a part of the file that no signature covers,
    such as an alternate data stream. A valid one stays valid whatever is put there, so finalize() counts them in full."""
    r.setdefault('outside_why', []).extend(t for _, t, _ in r['reasons'] if t not in {x[1] for x in before})


# What a program is or could do, and what honest ones are and do as well: a game's graphics add-on is a renamed library beside the
# game, with hotkeys and downloads. Aegis takes 91% of harmless programs for this harmless (LOOKS_CLEAN), and 0.21% of 90,000
# harmful ones. In such a program these facts are still named, but don't add up to a warning. Commands, addresses, disguises,
# a false maker, every hard fact and everything in a downloaded file count as before.
_ORDINARY = ('was renamed (built as ', 'signed with a certificate Windows does not trust', 'not digitally signed',
             'not every file inside this program was checked', 'could not check all of ')
NAMED_LIKE_WINDOWS = ' has the name of a Windows library and lies next to a program - '
TRANSLATED = ' (in the copy of a .NET program that Windows has translated, so it counts less)'
AFTER_IT = ' of compressed/encrypted data after the program (normal for installers)'


def _is_ordinary(t, path):
    if t.startswith('says it is made by '):             # (elsewhere anybody can put down a file with a large maker's name)
        return bool(re.match(r'[a-z]:\\(?:program files( \(x86\))?|windows\\(?:microsoft\.net\\)?assembly)\\', plain(path).lower()))
    return t in _CAN_DO or t.startswith(_IS_PACKED + _ORDINARY) or NAMED_LIKE_WINDOWS in t or t.endswith((TRANSLATED, AFTER_IT))


SIGNED_BUT = 'a signature only says who signed it: certificates are also bought and stolen, and honest signed programs do not look like this'


def finalize(r):
    if r.get('text_cut') and not (r['signed_valid'] and r.get('sig_discount', True)):
        # A very large program whose text was not all searched. With a signature Windows trusts that is a detail;
        # without one, the unread part is somewhere to hide, and the result says so.
        r['text_cut'] = False
        incomplete(r, f"only the first {human(STR_FAR)} of this program's text was checked")
    if r.get('packed_unread') and not (r['signed_valid'] and r.get('sig_discount', True)):
        # Installers of a kind Ellis can't open (NSIS, Inno Setup and others). That is ordinary, so it adds no
        # points, but nobody has looked at what they would install.
        for text in r['packed_unread']:
            add(r, 0, text)
            _incomplete(r, text)
    if r.get('cut_short'):
        # (every other gap is noted while the file is read, so here it shows whether this is the only one)
        r.setdefault('only_cut', not r['incomplete'])
        for text in r['cut_short']:
            add(r, 0, text)
            _incomplete(r, text)
    outside = [p for p, t, h in r['reasons'] if p > 0 and t in r.get('outside_why', ())]        # see not_covered()
    rest = [x for x in r['reasons'] if x[0] < 0 or x[1] not in r.get('outside_why', ())]
    hard = sum(p for p, t, h in rest if h)
    heur = sum(p for p, t, h in rest if not h and p > 0)
    neg = sum(p for p, t, h in rest if p < 0)
    # signed: heuristics count less, most for the big known publishers, and less so when Windows had no list to see
    # whether the certificate was withdrawn (apply_signature sets 'sig_discount' to 'part', or clears it), or when the
    # certificate of a downloaded file is new ('new')
    if r['signed_valid'] and r.get('sig_discount', True):
        part = r.get('sig_discount') == 'part'
        heur *= (0.5 if part else 0.4) if r.get('trusted_signer') else NEW_SIGNER[1] if r.get('sig_discount') == 'new' else (0.7 if part else 0.6)
    # What an Electron app's own code does is in other files. A signature or a known fingerprint speaks for this file
    # only, so it takes nothing off those points. The same goes for what lies outside the signed part of the file.
    # Unless the program file holds the fingerprint of that code, it matches, and a well-known publisher signed it: then
    # the code is as good as part of the file.
    app = r.get('app_code') or 0
    sealed = r.get('app_sealed') or 0
    if sealed and r['signed_valid'] and r.get('trusted_signer') and r.get('sig_discount', True):
        app, hard, heur = app - sealed, hard - sealed, heur + sealed * (0.5 if r.get('sig_discount') == 'part' else 0.4)
    s = int(min(100, round(max(0, hard - app + heur + neg)) + app + sum(outside)))
    if 20 <= s and r['signed_valid'] and r.get('sig_discount', True) and r.get('looks', 1) < 0.1 and not (hard or app or outside) and \
            all(t in _CAN_DO or t.startswith(_IS_PACKED) for p, t, h in rest if p > 0):
        s = 19              # a signed program that only has the means, and looks like no malware the model knows, is not suspicious
    if 20 <= s and not r['signed_valid'] and not r.get('downloaded') and r.get('looks', 1) < LOOKS_CLEAN and not (hard or app or outside) and \
            all(_is_ordinary(t, r['path']) for p, t, h in rest if p > 0):
        s = 19              # the same for one without a signature that came with other software: see _is_ordinary
    if s < 20 and r.get('despite_signature') and r['signed_valid'] and not r.get('trusted_signer') and neg >= -15:
        # Certificates are bought and stolen, and with its points cut and 15 taken off, no score of Aegis could show in a signed
        # program. (neg: a list of known files or a clean look-up, which say more than a signature, still settle it.)
        s = 20
        add(r, 0, SIGNED_BUT)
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
        v = NOTHING_FOUND
    r['verdict'] = v
    return r


ZIP_EXT = set('zip jar docx docm dotx dotm xlsx xlsm xlsb xltx xltm pptx pptm ppsx potx potm apk war ear'.split())


ISO_MARKS = b'CD001', b'BEA01'                             # at 0x8001 in a disc image
UNREADABLE_EXT = set('7z rar cab gz tgz bz2 xz txz tar iso vhd vhdx wim esd swm'.split())    # a name that promises an archive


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


def zip_list_at_end(data):
    """True when the file ends in a real zip: an end record with the list of files right in front of it. Whatever comes
    before, Java and unzip tools open that."""
    n = len(data)
    base = max(0, n - 65557)
    tail = bytes(data[base:])
    i = tail.rfind(b'PK\x05\x06')
    while i >= 0:
        if len(tail) - i >= 22:
            size = struct.unpack_from('<I', tail, i + 12)[0]
            at = base + i - size
            if i >= 20 and tail[i - 20:i - 16] == b'PK\x06\x07' or size and at >= 0 and bytes(data[at:at + 4]) == b'PK\x01\x02':
                return True
        i = tail.rfind(b'PK\x05\x06', 0, i)
    return False


PDF_START = 1024 + 5                    # PDF readers accept the mark "%PDF-" anywhere in the first 1,024 bytes
_PDF_OBJ_START = re.compile(rb'[0-9][\x00\t\n\x0c\r ]{1,20}[0-9]{1,5}[\x00\t\n\x0c\r ]{1,20}obj')


PACKED_EXT = set('zst tzst lzma tlz cpio lzh lha blend'.split())       # (Blender packs a scene with zstd)
PACKED_START = re.compile(rb'(?P<zst>\x28\xb5\x2f\xfd|[\x50-\x5f]\x2a\x4d\x18)|(?P<cpio>07070[127])|(?P<lha>..-lh[\w]-)|'
                          rb'(?P<lzma>\x5d\0\0.{2}(?:\xff{8}|.{5}\0{3}))', re.S)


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
    if h[:10] == b'ActiveMime':
        return 'mso'
    if h[:19] in (b'\0\1\0\0Standard Jet DB', b'\0\1\0\0Standard ACE DB'):
        return 'access'
    if h[:8] == b'MSWIM\0\0\0':
        return 'wim'
    if h[:6] == b'xar!\x00\x1c':
        return 'xar'
    if h[:16] == b'\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3':
        return 'onenote'
    if h[:8] in (b'conectix', b'vhdxfile'):
        return 'disk'
    if tar_header(h):
        return 'tar'
    if ext in PACKED_EXT and (m := PACKED_START.match(h)):      # (games keep their own data in some of these forms)
        return m.lastgroup
    if h[:4] == b'\x04\0\0\0' and h[16:17] == b'{' and (ext == 'asar' or h[17:].lstrip()[:7] == b'"files"'):
        return 'asar'
    try:
        if len(data) > 0x8006 and bytes(data[0x8001:0x8006]) in ISO_MARKS:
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
    if b'%PDF-' in (bytes(data[:PDF_START]) if ext == 'pdf' else h):
        return 'pdf'
    if rtf_start(h):
        return 'rtf'
    if ext in WEB:
        return 'web'
    if ext in SCRIPT or ext in SCRIPT_MORE or ext in SHORTCUT:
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
    if h[257:262] == b'ustar' and h[262] in b'\0 ':                 # (a script that unpacks tar files may have the word there by chance)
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


# Files up to this size are read into memory, larger ones are mapped. When a page of a map cannot be read (a bad place on
# the disk, a USB stick that was pulled out, on Linux also a file that got shorter), Python only turns that into an
# error inside mmap's own methods. Anything else that reads the map, a regular expression for example, ends the process.
READ_WHOLE = 64 * MB if IS_WINDOWS else 256 * MB
CUT_SHORT = 'the file got shorter while it was being read - scan it again'


def file_content(f):
    """What is in an open file: its bytes, or a read-only map of a large one. Close it when it is not bytes. Raises
    OSError when it cannot be read."""
    size = os.fstat(f.fileno()).st_size
    if not size:
        raise OSError(CUT_SHORT)
    if size <= READ_WHOLE:
        try:
            data = f.read(size)
            if len(data) < size:
                raise OSError(CUT_SHORT)
            return data
        except PermissionError:
            if not IS_WINDOWS:                  # Windows: another program locked a part of it. A map can still be read
                raise
        except MemoryError:
            pass
    elif not IS_WINDOWS:                        # there even slices of a map end the process: read first where sniff looks
        for at in (0, max(0, size - MB)):
            f.seek(at)
            f.read(MB)
    return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)


def _pieces(m, f):
    """The content in pieces for hash_all. Of a mapped file every piece is read from the file itself: see READ_WHOLE."""
    step = 4 * MB
    for pos in range(0, len(m), step):
        want = min(step, len(m) - pos)
        if f is None or isinstance(m, bytes):
            b = m[pos:pos + want]
        else:
            try:
                f.seek(pos)
                b = f.read(want)
            except PermissionError:
                if not IS_WINDOWS:
                    raise
                b = m[pos:pos + want]           # a part another program locked: slices of a map raise OSError if need be
            if len(b) < want:
                raise OSError(CUT_SHORT)
        yield b


def hash_all(r, m, f=None, cancel=None):
    """SHA-256, SHA-1 and MD5 of the whole file: m is what file_content(f) gave. Big files hash on three threads at
    once (hashlib releases the GIL), so a 1.4 GB installer costs one pass of the slowest hash instead of all three in
    a row. Nothing is set when the file cannot be read to its end, or when cancel (an event) is set meanwhile."""
    hs = [hashlib.sha256(), hashlib.sha1(), hashlib.md5()]
    if len(m) > 16 * MB:
        with ThreadPoolExecutor(2) as pool:
            for b in _pieces(m, f):
                if cancel is not None and cancel.is_set():
                    raise OSError('the scan was stopped before this file was read')
                rest = [pool.submit(h.update, b) for h in hs[1:]]
                hs[0].update(b)
                for x in rest:
                    x.result()
    else:
        for b in _pieces(m, f):
            for h in hs:
                h.update(b)
    r['sha256'], r['sha1'], r['md5'] = (h.hexdigest() for h in hs)


# ----------------------------------------------------------------------------- per-file cache (hashes, signatures)
# Keyed by path + size + modified time, so any change to a file throws its entry away. Kept in a database, see remembered.py.
CACHE_FILE = os.path.join(APP_DIR, 'scan-memory.db')
SIG_CACHE_DAYS = 7                          # signatures are re-checked weekly, so a newly revoked certificate shows up
_fc = {'data': None}
_fc_lock = threading.Lock()


def _fcache():
    _fc['used'] = time.monotonic()
    if _fc['data'] is None:
        import remembered
        _fc['data'] = remembered.Memory(CACHE_FILE)
        old = os.path.join(os.path.dirname(CACHE_FILE), 'scan-cache.json')      # until 2027, and never read any more
        if old != CACHE_FILE and os.path.exists(old):
            for p in (old, old + '.seal', old + '.tmp'):
                try:
                    os.remove(p)
                except OSError:
                    pass
    return _fc['data']


def cache_rest(after=600):
    """Lets go of the database once nothing has asked for it for `after` seconds. What is not saved yet is saved first."""
    with _fc_lock:
        d = _fc['data']
        if d is None or time.monotonic() - _fc.get('used', 0) < after:
            return False
        d.save()                                # (what could not be written is worked out again)
        d.close()
        _fc['data'] = None
    return True


_heap = {'used': 0.0, 'tidied': 0.0}


def _let_go():
    """The end of one file: nothing counted for it stays with this thread, and heap_rest is told."""
    # (not there: nothing was counted. It can be in sys.modules without this name: another thread is still importing it)
    forget = getattr(sys.modules.get('aegis'), 'forget_counts', None)
    if forget:
        forget()
    _heap['used'] = time.monotonic()


def heap_rest(after=60):
    """After checking files, Windows keeps memory ready that Ellis has given back, in case it is wanted again (about 5 MB). Once no
    file has been checked for `after` seconds, Windows is asked to let go of it: under a thousandth of a second, and only when a
    file was checked since the last time. Nothing is moved to the disk or taken from what is in use."""
    used = _heap['used']
    if not IS_WINDOWS or used <= _heap['tidied'] or time.monotonic() - used < after:
        return False
    _heap['tidied'] = used
    import ctypes
    k32 = ctypes.WinDLL('kernel32')
    k32.HeapSetInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    what = (ctypes.c_uint32 * 2)(1, 0)              # HEAP_OPTIMIZE_RESOURCES_INFORMATION: version 1, no flags
    return bool(k32.HeapSetInformation(None, 3, what, ctypes.sizeof(what)))         # all heaps, HeapOptimizeResources


_HASH_SIZES = (64, 40, 32)


def _entry_text(e):
    """How an entry is kept: as JSON, with the three fingerprints of a file in as few letters as they need."""
    h = e.get('h')
    if isinstance(h, list) and tuple(map(len, h)) == _HASH_SIZES:
        try:
            e = dict(e, h=base64.b64encode(bytes.fromhex(''.join(h))).decode('ascii'))
        except ValueError:
            pass
    return json.dumps(e, separators=(',', ':'))


def _entry(text):
    if not text:
        return None
    try:
        e = json.loads(text)
        h = e.get('h')
        if isinstance(h, str):
            x = base64.b64decode(h).hex()
            e['h'] = [x[:64], x[64:104], x[104:]]
        return e
    except (ValueError, AttributeError):
        return None


def _open_sharing_all(path, flags):
    """An opener for open(): the same file descriptor Python would make, from V.open_to_read."""
    import ctypes
    import msvcrt
    h = V.open_to_read(path)
    try:
        return msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    except Exception:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))
        raise


def work_folder():
    """A folder for the copy of an archive that Windows' tar.exe has to read. It names the process that made it, so that one
    left behind (Ellis was ended, or the PC went off, in the middle of a scan) can be told from one in use."""
    return tempfile.mkdtemp(prefix=f'unpack-{os.getpid()}-', dir=APP_DIR)


def clear_work_folders(now=None):
    """Deletes the folders of work_folder() whose process is gone. A copy can be 1 GB. Returns how many went."""
    gone, now = 0, time.time() if now is None else now
    try:
        names = [n for n in os.listdir(APP_DIR) if n.startswith('unpack-')]
    except OSError:
        return 0
    for n in names:
        path, m = os.path.join(APP_DIR, n), re.fullmatch(r'unpack-(\d{1,10})-\w+', n)
        try:
            made = os.stat(path).st_mtime
            if m:
                if _still_runs(int(m[1]), made):
                    continue
            elif not re.fullmatch(r'unpack-\w{8}', n) or now - made < 86400:      # up to 1.8.11 the name had no process
                continue
            shutil.rmtree(path)                     # (never follows a link: Python refuses)
            gone += 1
        except OSError:
            pass
    return gone


def _still_runs(pid, made):
    """Whether the process that made a folder at the time `made` still runs, and is not a later one with the same number."""
    if pid == os.getpid():
        return True
    if os.name == 'nt':
        born = V.running_since(pid)
        return born is not None and born / 1e7 - 11644473600 <= made + 2
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass
    return True


def open_shared(path):
    """open(path, 'rb') for a file being scanned, without getting in anyone's way and without waiting for a program that
    holds the file (V.open_to_read). Ellis keeps reading the same file to the end, whatever happens to its name.
    (ransom.read_head does the same for the watch.)"""
    if os.name != 'nt':
        return open(path, 'rb')
    return open(path, 'rb', opener=_open_sharing_all)


_usn_api = []


def _change_time(st):
    """st_ctime of a file on Linux or macOS: the system sets it at every change and programs cannot. FAT and exFAT have
    no such time and show the modified time or, on older systems, the creation time instead, in steps of 10 ms or
    more: 0. (A drive that only counts whole seconds gives 0 too. Its files are then read at every scan.)"""
    c = st.st_ctime_ns
    return c if c % 10_000_000 else 0


def file_usn(path):
    """The file's NTFS change number (USN): Windows raises it whenever the file's data, times or attributes change,
    and a program cannot set it back. 0 when it cannot be read (FAT/exFAT drives, some network shares). Linux and
    macOS keep the time of the last change for the same purpose."""
    if not IS_WINDOWS:
        try:
            return _change_time(os.stat(path))
        except OSError:
            return 0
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
    on every write and a program cannot lower it (Linux and macOS: the time of the last change, see file_usn). On
    drives without one (FAT, exFAT) the number is 0 and nothing is reused (cache_get). Entries written by earlier
    versions have a shorter key and are simply checked again once."""
    return _stat_key(st) + [file_usn(path)]


def cache_get(path, st, part, other=None):
    """What is remembered as `part` of an unchanged file, or None. With `other` a pair: that part as well (or None)."""
    with _fc_lock:
        text = _fcache().get(path)
    e = _entry(text)
    k = e.get('k') if e else None
    if not isinstance(k, list) or len(k) != 5 or k[:4] != _stat_key(st):
        return None                                         # cheap parts first: no file is opened for a miss
    v = e.get(part)
    if v is None:
        return None
    usn = file_usn(path)
    # On drives without a change number (FAT, exFAT, some shares) nothing shows that a file was rewritten with its size
    # kept and its times put back, so nothing is reused there: the file is checked again.
    if not usn or k[4] != usn:
        return None
    return (v, e.get(other)) if other else v


_one_reader = threading.Lock()


def _content(path, st):
    """The SHA-256 of a file on a drive without change numbers, or '' when the drive has them, or when it changed meanwhile or is
    too large to be worth it. One file at a time: many such drives are USB sticks and hard disks."""
    if file_usn(path) or st.st_size > 2048 * MB:
        return ''
    try:
        with _one_reader, open_shared(path) as f:
            sha = hashlib.file_digest(f, 'sha256').hexdigest()
        return sha if _stat_key(os.stat(path)) == _stat_key(st) else ''
    except OSError:
        return ''


def _same_content(path, st):
    """What cache_get(path, st, 'v', 'h') gives, for a file on a drive where nothing shows whether it was rewritten: the earlier result
    counts only when the whole file is read and is still the same, byte for byte."""
    with _fc_lock:
        text = _fcache().get(path)
    e = _entry(text)
    k, v = (e.get('k'), e.get('v')) if e else (None, None)
    if not isinstance(k, list) or len(k) != 5 or k[4] or k[:4] != _stat_key(st) or not isinstance(v, dict):
        return None
    sha = (v.get('all') or v).get('sha256')
    return (v, None) if sha and _content(path, st) == sha else None


def cache_put(path, st, part, value, key=None):
    """`key` is the file's _cache_key taken BEFORE the fact was worked out. Callers that read the file pass it, so a
    file that changed while it was being read is stored under the old key and never matches again."""
    k = key or _cache_key(st, path)
    with _fc_lock:
        f = _fcache()
        e = _entry(f.get(path))
        if not e or e.get('k') != k:
            e = {'k': k}
        e[part] = value
        f.put(path, _entry_text(e))


def cache_save():
    with _fc_lock:
        if _fc['data'] is not None:
            _fc['data'].save()


# ----------------------------------------------------------------------------- reusing clean results of unchanged files
# Like the "fingerprinting" big antivirus products do: a file that was clean last time and has not changed since (the same file
# in the same place, and Windows counted no change to it) is not read again while nothing that could change its result has
# changed: the rules (RULES_REV), the model, the words and sites on the threat list, the scan settings. Its fingerprint is compared
# with the threat lists of today in every scan, and its signature is looked at again every week.
# Every file is read afresh within two months all the same, a few with each scan and not all of them at once.
AGAIN_DAYS = 28


RULES_REV = '2027-01-02.179'          # bump whenever detection rules change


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
        own_rules = yararules.refresh()         # rules the user changed since are loaded now, for this scan
        if not yararules.available():           # what was found clean without the named rules is looked at again with them
            own_rules = f'{own_rules} without named rules'
    except Exception:
        own_rules = ''
    y, w, _ = datetime.date.today().isocalendar()
    parts = (RULES_REV, _intel['meta'].get('updated') or '', ioc, model, own_rules, y, w,
             bool(settings.get('online')), bool(settings.get('defender', True)), bool(settings.get('aegis', True)),
             # whether these services are asked, never the keys themselves
             *(bool((settings.get(k) or '').strip()) for k in ('vt_key', 'mb_key')))
    return hashlib.sha1(repr(parts).encode()).hexdigest()[:12]


def reuse_gen(settings):
    """What a remembered result of scan_files depends on. Not the lists of known files: those are compared with each file again
    (_listed_now). Until 2027 every new list, and every new week, had each file read again."""
    words = hashlib.sha1(repr([sorted(IOCS[k]) for k in ('strings', 'domains')]).encode('utf-8', 'replace')).hexdigest()
    try:
        import aegis
        model = aegis.active_sha256()
    except Exception:
        model = ''
    try:
        import yararules
        own_rules = yararules.refresh()         # rules the user changed since are loaded now, for this scan
        if not yararules.available():           # what was found clean without the named rules is looked at again with them
            own_rules = f'{own_rules} without named rules'
    except Exception:
        own_rules = ''
    online = bool(settings.get('online'))
    # (not whether Defender is asked: whoever wants its answer asks when it is missing, see still_to_ask. The system check never does,
    # and until 2027 it and the scans threw each other's results away.)
    parts = (RULES_REV, words, model, own_rules, online, bool(settings.get('aegis', True)),
             # whether these services are asked, never the keys themselves; what they say about a file can be another thing next week
             *((bool((settings.get(k) or '').strip()) for k in ('vt_key', 'mb_key')) if online else ()),
             datetime.date.today().isocalendar()[:2] if online else '')
    return hashlib.sha1(repr(parts).encode()).hexdigest()[:12]


def lists_gen():
    """Which lists of known files are in use. Only results of files with others inside them depend on it (listed_hash), and warnings,
    which may have come from a list that is shorter now."""
    own = [sorted(IOCS[k]) for k in ('sha256', 'sha1', 'md5', 'names', 'folders')]
    return hashlib.sha1(repr((own, _intel['meta'].get('updated') or '', len(INTEL_HASHES))).encode('utf-8', 'replace')).hexdigest()[:12]


def _too_old(path, day, most):
    """Was this result worked out more than `most` days ago, and for each file some days more, so that not all of them are due in
    the same scan?"""
    try:
        age = (datetime.date.today() - datetime.date.fromisoformat(day)).days
    except (TypeError, ValueError):
        return True
    return not 0 <= age < most + (zlib.crc32(path.lower().encode('utf-8', 'replace')) % most if most >= AGAIN_DAYS else 0)


def scan_in_order(files, settings, **more):
    """A list of the results, in the order of the files, for checks that wait for all of them anyway. Read by several processes."""
    import hands
    files = list(dict.fromkeys(files))
    got = {r['path']: r for r in scan_files(files, settings, total=len(files), hands=hands.how_many(len(files)), **more)}
    return [got[p] for p in files if p in got]


def _listed_now(r):
    """Is this file, clean before, on a threat list now: by its fingerprint, its name or its folder?"""
    q = dict(r, reasons=[])
    ioc_checks(q, r['path'])
    return bool(q['reasons'] or q['known_malware'])


def clean_result_cached(path, gen, lists=None):
    """(result or None, stat). The result is the earlier clean verdict when it may be reused. lists: lists_gen() of this scan."""
    try:
        st = os.stat(path)
    except OSError:
        return None, None
    v, hashes = cache_get(path, st, 'v', 'h') or _same_content(path, st) or (None, None)
    if not isinstance(v, dict) or v.get('g') != gen or 'i' in v and not _seen_twice(v['i']) or 'w' in v and app_code_keys(path) != v['w'] \
            or _too_old(path, v.get('t'), 7 if 'i' in v or 'all' in v else AGAIN_DAYS) or 'l' in v and v['l'] != (lists or lists_gen()):
        return None, st
    r = file_result(path, st.st_size)
    if 'all' in v:
        r.update(v['all'], path=r['path'], name=r['name'])
        r['reasons'] = [tuple(x) for x in r['reasons']]
        if _listed_now(r):
            return None, st
        r.update(_cached=True, _sig=v.get('z'))
        return r, st
    r['verdict'] = NOTHING_FOUND
    if hashes and len(hashes) == 3:
        r['sha256'], r['sha1'], r['md5'] = hashes
    for k in ('kind', 'score', 'level', 'verdict', 'sha256', 'sha1', 'md5', 'signed_valid', 'signer', 'sig_status',
              'downloaded', 'company', 'original_name'):
        if k in v:
            r[k] = v[k]
    r['reasons'] = [tuple(x) for x in v.get('reasons') or [] if isinstance(x, list) and len(x) == 3]
    r['details'] = dict(v.get('details') or {})
    r['incomplete'] = 'i' in v
    r['details']['Last check' if 'i' in v else 'Last full check'] = f'{v.get("t", "earlier")} (unchanged since, so that result was reused)'
    if _listed_now(r):
        return None, st
    r['_cached'] = True
    r['_sig'] = v.get('z')
    return r, st


def _seen_twice(i):
    return isinstance(i, list) and len(i) == 2 and i[1] == 2


def _incomplete_again(r, st, gen):
    """[what the check of this file came to, 1 or 2: how often in a row], for a file that could not be checked completely. Some
    never can be (a few gigabytes, or packed in a way Ellis cannot undo), and took minutes in every daily check. The second time
    it comes to exactly the same, that result is reused for a week, and it still says "not fully checked". Once is enough only when
    the PC was not busy with other things meanwhile (look_at)."""
    now = hashlib.sha1(repr((r['score'], sorted((p, t) for p, t, _ in r['reasons']))).encode('utf-8', 'replace')).hexdigest()[:12]
    v = cache_get(r['path'], st, 'v')
    was = v.get('i') if isinstance(v, dict) and v.get('g') == gen else None
    return [now, 2 if r.get('steady') or isinstance(was, list) and was[:1] == [now] else 1]


def _is_gone(path, e):
    """Was this file deleted since it was listed, as setups, builds and browsers do with their temporary files all the time? Not
    when its drive or network folder is what is missing: then nobody knows about the file."""
    return getattr(e, 'winerror', None) in (2, 3) and os.path.exists(os.path.join(os.path.splitdrive(path)[0], os.sep))


def remember_clean(r, st, gen, key=None, stopped=False, sig=None, lists=None):
    """sig: what Windows said about its signature, when it was asked. lists: lists_gen() as it was when this scan began."""
    if st is None or r.get('allowed') or r['error'] or r.get('incomplete') and (stopped or r.get('crashed') or 'scan stopped' in r['details']) or r.get('not_asked') or r['known_malware'] \
            or r['bomb'] or r['kind'] in ('cloud', '?') or r.get('app_keys', 0) is None or r.get('alone'):
        return
    if r['level'] != 'low' or r['score'] >= 20:
        return _remember_warning(r, st, gen, key, sig, lists)
    v = {k: r[k] for k in ('kind', 'score', 'level', 'verdict', 'sha256', 'sha1', 'md5', 'signed_valid', 'signer',
                           'sig_status', 'downloaded', 'company', 'original_name') if r.get(k) not in (None, '', False, 0)}
    # What most files have is left out: clean_result_cached puts it back. (There can be 100,000 of these.)
    if v.get('level') == 'low':
        del v['level']
    if v.get('verdict') == NOTHING_FOUND:
        del v['verdict']
    if cache_get(r['path'], st, 'h') == [r['sha256'], r['sha1'], r['md5']]:
        for k in ('sha256', 'sha1', 'md5'):
            v.pop(k, None)
    v['reasons'] = [list(x) for x in sorted(r['reasons'], key=lambda x: -abs(x[0]))[:4]]
    v['details'] = {k: d for k, d in list(r['details'].items())[:4] if isinstance(d, str) and len(d) < 200}
    for k in ('reasons', 'details'):
        if not v[k]:
            del v[k]
    v['g'], v['t'] = gen, datetime.date.today().isoformat()
    if r.get('incomplete'):
        v['i'] = _incomplete_again(r, st, gen)
    if r.get('inside'):
        v['l'] = lists or lists_gen()    # files in it were compared with the lists of known files
    if sig:
        v['z'] = list(sig[:2])
    if 'app_keys' in r:
        v['w'] = r['app_keys']                  # an Electron app's own code: it can change while the program does not
    cache_put(r['path'], st, 'v', v, key)


def _remember_warning(r, st, gen, key, sig, lists):
    """What was found in a file that gets a warning, whole, for a week: the next scan then says the same about it at once. A file on a
    threat list, one that Defender knows and one that was not checked completely are always read again."""
    if r.get('incomplete') or r['level'] not in LEVELS:
        return
    try:
        whole = json.loads(json.dumps({k: x for k, x in r.items() if not k.startswith('_') and k not in ('path', 'name')}))
    except (TypeError, ValueError):
        return
    if len(json.dumps(whole)) > 50_000:
        return
    v = {'all': whole, 'g': gen, 't': datetime.date.today().isoformat(), 'l': lists or lists_gen()}
    if sig:
        v['z'] = list(sig[:2])
    if 'app_keys' in r:
        v['w'] = r['app_keys']
    cache_put(r['path'], st, 'v', v, key)


def _unmarked_wide(b):
    """The two- or four-byte encoding this text without a mark looks like, or ''. The first 4 KB decide: every second
    byte zero is UTF-16, three of four is UTF-32. Counting zero bytes over the whole file let a script hide by adding a
    run of them at its end, which made all of it read as two-byte gibberish while cmd.exe ran it as written."""
    if b[:2] in (b'\xff\xfe', b'\xfe\xff') or b[:3] == b'\xef\xbb\xbf':
        return ''
    head = b[:4096]
    n = max(len(head) // 2, 1)
    odd, even = head[1::2].count(0) / n, head[0::2].count(0) / n
    if odd > 0.9 and even > 0.4 and len(b) % 4 == 0:
        return 'utf-32-le'
    if even > 0.9 and odd > 0.4 and len(b) % 4 == 0:
        return 'utf-32-be'
    if odd > 0.6 and even < 0.2:
        return 'utf-16-le'
    if even > 0.6 and odd < 0.2:
        return 'utf-16-be'
    return ''


def narrow_text(data, full, cap):
    """The same text read byte by byte, without its zero bytes, when get_text only guessed that it is UTF-16 or UTF-32
    (full: what get_text returned); '' when that reads no different. A script host does not guess like that: behind a
    first comment, or in front of a tail, with a zero after every letter, it runs plain commands that the guess turned
    into gibberish."""
    b = bytes(data[:cap])
    if not _unmarked_wide(b):
        return ''
    t = b.replace(b'\0', b'').decode('latin1').lower()
    return '' if t == full else t


def get_text(data, cap=4 * MB, as_is=False):
    """The text of a file, in lower case (as_is: with its capitals, which encoded text needs)."""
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
        t = b.decode(_unmarked_wide(b) or 'utf-8', 'replace')
    # a zero character is nothing to the programs that run scripts, so one inside a word must not split it here
    t = t.replace('\x00', '')
    return t if as_is else t.lower()


# ----------------------------------------------------------------------------- name / location / download checks
_LIKE_A_DOT = str.maketrans(dict.fromkeys('\u2024\uff0e\ufe52\ua4f8\u0701\u0702\u3002\uff61', '.'))
_TO_STARTUP = re.compile(r'(?:^|/)start menu/(?:programs/)?startup/[^/]', re.I)


_MEDIA = r'webp|heic|heif|tiff?|bmp|mkv|webm|wmv|wav|flac|m4[av]|epub|mobi|psd|od[tsp]|xls[mb]|docm|pub|ics|vcf|torrent|srt|dwg|hwpx?|wps|pps[xm]?|pptm|dotm|xps|jfif|avif|ogg|opus|aac|wma|mpe?g|flv|3gp|vob|mht|p7m'
_PAPERS = r'pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|mp[34]|mov|avi|html?'
# More names with two endings. Left out is what honest people make: data.json.js, notes.csv.py, paper.pdf.url (a link that was dragged to the
# desktop), photo.webp.lnk. Among 2.5 million real names none was of this kind.
_DISGUISED = re.compile(rf'\.(?:(?:{_MEDIA})[\s_.\-]*\.(?:exe|scr|com|pif|bat|cmd|jse|vbs|vbe|wsf|hta|msi|ps1|cpl|jar)'
                        r'|(?:csv|xml|json|log|svg|eml|msg)[\s_.\-]*\.(?:exe|scr|com|pif|hta|vbe|jse|cpl)'
                        rf'|(?:{_PAPERS}|{_MEDIA})[\s_.\-]*\.(?:wsh|msix|appx|jar|msc|library-ms|search-ms|settingcontent-ms|application|appref-ms|xll'
                        r'|msixbundle|appxbundle|appinstaller|rdp|pyw|wsc|sct|diagcab|jnlp|searchconnector-ms|xlam|wll|iqy|slk|scf|msp))$', re.I)
_PARTS = re.compile(r'\.(?:Json|Xml|Csv|Log|Svg|Msg)\.exe$')             # (Company.Product.Json.exe: how .NET programs are named)
_SECOND = re.compile(r'\s?(?:\(\d{1,3}\)|\[\d{1,3}\])$')                 # invoice.pdf (1).exe: what a browser calls the second download
# (not sound and film: Discography.FLAC.iso is a disc of those)
_DISGUISED_DISC = re.compile(r'\.(?:pdf|docx?|docm|xls[xmb]?|pptx?|txt|rtf|jpe?g|png|gif|html?|webp|hei[cf]|tiff?|bmp|epub|od[tsp]|csv|eml|msg)[\s_.\-]*\.(?:iso|img|vhdx?)$', re.I)


def name_checks(r, name, prefix=''):
    path = name.replace('\\', '/')
    base = path.rsplit('/', 1)[-1].translate(_LIKE_A_DOT)
    if prefix and ('..' in path.split('/') or path[:1] == '/' or path[1:2] == ':') and _TO_STARTUP.search(path):
        add(r, 45, 'puts a file into the startup folder of Windows when it is unpacked', True)
    if re.fullmatch(r'www\.[\w-]{2,60}(?:\.[\w-]{2,60}){0,3}\.com', base, re.I):
        add(r, 25, prefix + 'program that has the name of a website: a file that ends in .com is started, not opened in the browser')
    import nearname
    stem, dot, end = base.rstrip('. ').rpartition('.')                    # (Windows leaves out dots and blanks at the very end)
    looks = _SECOND.sub('', nearname.plain(stem)) + dot + end
    real = nearname.taken_for(base)
    if real:
        add(r, 30, prefix + f'its name is made to be taken for {real}, a program of Windows')
    if '\u202e' in base or '\u202d' in base:
        add(r, 40, prefix + 'name hides its real extension with an invisible right-to-left character', True)
    if re.search(r'\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|mp[34]|mov|avi|zip|rar|html?)[\s_.\-]*(?:\.(?:exe|scr|com|pif|bat|cmd)){0,2}\.'
                 r'(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi|ps1|cpl)$', looks, re.I) and not (
            # (Iterator.zip.js: code is named after the function it holds. Nobody opens a file in there by a double click)
            base.endswith('.js') and re.search(r'[/!]node_modules/[^/]+/', '!' + (name if re.search(r'[/\\]', name) else r['path']).replace('\\', '/'))):
        add(r, 35, prefix + f'double extension "{base}": looks like a document or picture but is a program')
    elif _DISGUISED.search(looks) and not _PARTS.search(base):
        add(r, 35, prefix + f'double extension "{base}": looks like a document or picture but is a program')
    elif _DISGUISED_DISC.search(looks):
        add(r, 35, prefix + f'double extension "{base}": looks like a document or picture but is a disc image, which can hold a program')
    if ext_of(base) in SCRIPT_COMPILED and '__pycache__/' not in name.replace('\\', '/'):
        unread_code(r, base)                    # (Python imports a file from __pycache__ only next to its readable source)
    if re.search(r'\s{6}\S', base[-1024:]):      # same matches as \s{6,}\S, without the quadratic search on a huge name
        add(r, 15, prefix + 'long run of spaces in the name, used to push the real extension out of view')


def unread_code(r, name):
    """Remembers a script that is stored compiled. Ordinary programs, above all those made with Python, come with
    thousands of these, so analyze_file says it only of what came from the internet and of AutoIt's .a3x."""
    if ext_of(r.get('unread_code') or '') != 'a3x':
        r['unread_code'] = name.replace('\\', '/').rsplit('/', 1)[-1][:60]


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
    segs = path.split('\\')
    for i, seg in enumerate(segs[3:-1], 3):
        # (one with further folders below it is a tool's work folder or cache: malware lies in it, or right below)
        if len(segs) - 2 - i <= 1 and (re.fullmatch(r'[A-Z]{12,}|\d{9,}', seg) or (
                re.fullmatch(r'[A-Za-z0-9]{20,}', seg) and not re.search(r'[aeiouAEIOU]{1}[a-z]{2}', seg))):
            add(r, 12, f'sits in a randomly named folder ("{seg}"), a common malware hiding place')
            break
    if kind == 'pe':
        if '\\appdata\\local\\temp\\' in pl or pl.startswith('c:\\windows\\temp'):
            add(r, 6, 'program in a Temp folder')
        if re.match(r'^c:\\programdata\\[^\\]+$', pl) or re.match(r'^c:\\users\\[^\\]+\\appdata\\(roaming|local)\\[^\\]+$', pl):
            add(r, 12, 'program placed loose in the top of ProgramData/AppData (unusual for real apps)')
        if name in BROWSER_SIGNERS:
            add(r, 45, BROWSER_IMPOSTER + f' ({r["name"]}) but is not signed by its maker', True)
        elif name in SYSTEM_PROC_NAMES and not of_a_container(path):
            add(r, 45, SYSTEM_IMPOSTER + f' ({r["name"]}) but lives outside Windows', True)
        base = os.path.splitext(name)[0]
        if ext_of(path) == 'dll' and (base in SIDELOAD_NAMES or base in COMMON_LIBRARIES):
            folder = os.path.dirname(path)
            r['alone'] = True                   # so far: a program may still arrive, see remember_clean
            try:
                if any(e.lower().endswith('.exe') for e in os.listdir(folder)):
                    r['alone'] = False
                    if base in SIDELOAD_NAMES:
                        add(r, 18, f'"{r["name"]}"' + NAMED_LIKE_WINDOWS +
                                   'this can be a trick (DLL side-loading) to make a trusted app load malware')
                    else:
                        # 1 point: an app that was downloaded and unpacked today gets 18 for each of its unsigned files
                        add(r, 1, f'"{r["name"]}" is a library many programs bring along, and it lies next to a program - '
                                  f'usually harmless, but malware has used the name to be loaded by a trusted app')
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


_inside = threading.local()                  # how many files inside others this thread has compared with the lists


def listed_hash(r, data):
    """For a file read out of an archive: is its fingerprint on the user's threat list or the abuse.ch list? A listed
    sample is the same sample when it is zipped."""
    _inside.n = getattr(_inside, 'n', 0) + 1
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
        with open_shared(path + ':Zone.Identifier') as f:       # (a program can hold a stream, too: open_shared does not wait)
            txt = f.read(4096).decode('utf-8', 'replace')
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


def _link_listed(url, parts, host):
    """Is this link on the list of links that spread malware? The same link can be written with http or https, with
    the usual port spelled out, with another "#..." at its end, or with a differently written host name. The "?..."
    part counts: with another one it can be another file."""
    if url.strip().lower() in INTEL_URLS:
        return True
    if not INTEL_URLS or parts.scheme not in ('http', 'https'):
        return False
    try:
        port = parts.port
    except ValueError:                              # not a number
        return False
    ports = ('', ':80', ':443') if port in (None, 80, 443) else (f':{port}',)
    ends = [(parts.path or '/') + ('?' + parts.query if parts.query else '')]
    if ends[0] == '/':
        ends.append('')
    if parts.fragment:                              # some sites name the file after the "#": such an entry needs it
        ends += [e + '#' + parts.fragment for e in ends]
    names = {f'[{h}]' if ':' in h else h for h in (host, parts.hostname)}       # an entry can have the odd spelling too
    return any(f'{scheme}://{name}{p}{e}'.lower() in INTEL_URLS
               for scheme in ('http', 'https') for name in names for p in ports for e in ends)


def _link_c2(parts, host):
    """c2_family() for the server a link leads to: only for the exact address and port, because many sites can share
    one address."""
    if not re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host):
        return None
    try:
        port = parts.port or {'http': 80, 'https': 443}.get(parts.scheme)
    except ValueError:
        return None
    fam = c2_family(host, port)
    return None if fam is None else (f'{host}:{port}', fam)


# Short brand names are also parts of ordinary words (pineapple, amsterdam-siding, intelligent). They count only as a
# word of the address, alone or with a word that belongs to the brand or to a download or sign-in page.
SHORT_BRANDS = ('msi', 'amd', 'intel', 'apple', 'riot', 'asus')
SHORT_BRAND_RX = re.compile(
    r'(?:^|[-.]|(?:get|my|the|free|new|download|official|secure|login|signin|verify|support|update)s?)'
    r'(msi|amd|intel|apple|riot|asus)'
    r'(?=$|[-.\d]|id|i?cloud|care|pay|music|tv|watch|store|shop|support|help|account|login|signin|secur|verif|update|'
    r'download|install|setup|driver|software|app|game|client|official|global|online|web|site|pc|gpu|cpu|vga|graphic|'
    r'radeon|ryzen|adrenalin|catalyst|after|burner|kombustor|dragon|center|xtu|arc|vanguard|valorant|launcher|rog|'
    r'armou?ry|aura|tuf|bios|motherboard|laptop|mac|iphone|ipad|itunes|findmy|usa|com|net|org|inc|'
    r'gift|card|wallet|refund|bill|invoice|service|unlock|locat|points|reward|chipset)')


def private_ip(hn):
    """Is this an address inside the user's own network (a router, a network drive) or this PC itself?"""
    try:
        ip = ipaddress.ip_address(hn.split('%')[0])
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def judge_url(r, url, what='downloaded from', exec_like=True, seen=None):
    """seen: the kinds of soft reason already given for the same download. They are not given a second time, since the
    page and the file it links to usually lie on one site. Threat lists always count."""
    seen = set() if seen is None else seen
    try:
        parts = urllib.parse.urlsplit(browser_address(url))
        hn = site_name(parts.hostname or '')
    except ValueError:
        return
    if not hn or len(hn) > 1000:                    # longer than any name that can be looked up
        return

    def soft(kind, pts, text, hard=False):
        if kind not in seen:
            seen.add(kind)
            add(r, pts, text, hard)
    tld = hn.rsplit('.', 1)[-1]
    listed = next((d for d in [hn] + _parents(hn) if d in INTEL_DOMAINS), None)    # looked up once: the lists can change
    c2 = _link_c2(parts, hn)
    if _link_listed(url, parts, hn):
        r['known_malware'] = True
        add(r, 85, f'{what} a link that is on the abuse.ch lists of malware links', True)
    elif c2:
        add(r, 60, f'{what} a server ThreatFox lists as a malware control server ({c2[0]}' + (f', {c2[1]})' if c2[1] else ')'), True)
    elif listed:                                    # before the next one, which says less about the site
        dom = listed
        fam = INTEL_FAMILY.get(dom)
        add(r, 60, f'{what} a site ThreatFox lists as used by malware ({dom}' + (f', {fam})' if fam else ')'), True)
    elif hn in INTEL_HOSTS:
        add(r, 40, f'{what} a site with a page or file on the abuse.ch lists of malware links ({hn})', True)
    dom = next((d for d in IOCS['domains'] for s in (site_name(d),) if s and (hn == s or hn.endswith('.' + s))), None)
    if dom:
        r['known_malware'] = True
        add(r, 70, f'{what} a site on {whose_list("domains", dom)} of malware sites ({hn})', True)
    if re.fullmatch(r'[\d.]+', hn) or ':' in hn:
        if exec_like or not private_ip(hn):         # a photo from the network drive at home is nothing to report
            soft('ip', 15, f'{what} a bare IP address ({hn}) instead of a named website')
    elif tld in BAD_TLDS and exec_like:
        soft('ending', 15, f'{what} a ".{tld}" site - an ending that often appears on threat lists')
        flat = hn.replace('-', '').replace('.', '')
        short = {m.group(1) for m in SHORT_BRAND_RX.finditer(hn)}
        for b in BRANDS:
            if b in short or b not in SHORT_BRANDS and b.replace('-', '') in flat:
                soft('brand', 25, f'{what} "{hn}", an address that uses the name "{b}" on a ".{tld}" site', True)
                break
    if exec_like and any(a in hn for a in ABUSED_HOSTS):
        soft('sharing', 8, f'{what} a file-sharing site where anyone can upload programs ({hn})')


_streams_api = None
# The "downloaded from" mark as Windows and browsers write it. Anyone can give a stream that name, so only one with
# nothing but these lines is passed over. (Characters no address holds as they are mean it is checked like any stream.)
_MARK_URL = (rb'(?:(?:(?:https?|ftps?|ms-[a-z-]{1,40}):/|blob:[a-z]{1,20}:/|data:[\w/+.=;-]*,)[^\s<>"|]*|about:[a-z]{0,20}(?=[\r\n]|$)|'
             rb'(?:file:/|[a-z]:\\|\\\\)[^\r\n<>"|]*)')
_DOWNLOAD_MARK = re.compile(
    rb'(?:\xef\xbb\xbf)?\[ZoneTransfer\]\s*(?:(?:(?:App(?:Defined)?)?ZoneId=[0-9]{1,3}|(?:HostUrl|ReferrerUrl)=(?:' + _MARK_URL +
    rb')?|(?:HostIpAddress|LastWriterPackageFamilyName)=[\w.:-]*)(?:[\r\n]+|$))*\x00?', re.I)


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
    return any(size >= 64 and starts_like_program(f'{path}:{name}') for name, size in alt_streams(path))


def _download_mark(path, name, size):
    """True for the genuine "downloaded from" mark, which needs no check (motw_checks rates its addresses)."""
    if name.lower() != 'zone.identifier' or size > 64 * KB:
        return False
    try:
        with open_shared(f'{path}:{name}') as f:
            return bool(_DOWNLOAD_MARK.fullmatch(f.read(64 * KB + 1)))
    except OSError:
        return False


def stream_checks(r, path, ctx):
    """Looks inside the file's alternate data streams. A program, shortcut or script kept in one is checked like a
    file of its own and reported with the file that carries it. Other streams (the "downloaded from" mark, notes
    left by sync tools) are left alone unless their text does what a harmful script does."""
    members, before = [], list(r['reasons'])
    todo = [(n, s) for n, s in alt_streams(path) if s >= 16 and not _download_mark(path, n, s)]
    if len(todo) > 64:
        todo.sort(key=lambda t: not starts_like_program(f'{path}:{t[0]}'))      # any number of notes hides no program
        incomplete(r, f'{len(todo) - 64:,} alternate data streams of this file were not checked (limit of 64)')
    for k, (name, size) in enumerate(todo[:64]):
        if ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k:,} alternate data streams of this file were not checked (time/size limit)')
            break
        try:
            with open_shared(f'{path}:{name}') as f:
                data = f.read(min(size, 64 * MB))
        except OSError:
            incomplete(r, f'could not read the alternate data stream "{name[:60]}" of this file')
            continue
        ctx['budget'] -= len(data)
        kind = sniff(data, name)
        named = kind in ('pe', 'lnk', 'script', 'urlfile') or ext_of(name) in DANGEROUS
        text = kind == 'other' and size <= MB and b'\x00\x00\x00' not in data[:4096]
        if not (named or text or kind in ('zip', '7z', 'rar', 'cab', 'ole', 'iso', 'disk', 'chm', 'class', 'onenote', 'access')):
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
    not_covered(r, before)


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
        exec_like = r['kind'] in ('pe', 'script', 'lnk', 'urlfile', 'zip', '7z', 'rar', 'iso', 'disk', 'rawdisk', 'wim', 'xar', 'ole', 'cab',
                                  'onenote', 'chm', 'web', 'access') or ext_of(path) in DANGEROUS
        seen = set()
        for u, w in ((host, 'downloaded from'), (ref, 'download started on')):
            if u and not u.startswith(('about:', 'blob:about')):
                judge_url(r, u, w, exec_like, seen)
        if r['kind'] in ('iso', 'disk', 'rawdisk', 'wim') or ext_of(path) in ('iso', 'img', 'vhd', 'vhdx', 'wim', 'esd', 'swm'):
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


PUP_WORDS = frozenset(n for rule in PUP_RULES for n in (*rule[2], *(rule[4] or ())))


def pup_checks(r, blob, found=None):
    """blob: the file's lower-case bytes (a program's strings or a script's text)."""
    if found is None and len(blob) >= ONE_PASS:
        found = words_in(blob, PUP_WORDS)
    for pts, text, needles, need, also in PUP_RULES:
        hits = contains_any(blob, needles, found)
        if len(hits) >= need and (also is None or contains_any(blob, also, found)):
            add(r, pts, 'potentially unwanted: ' + text)
            r['pup'] = True

TOOLKIT_NORMAL = {'can record keystrokes', 'can take screenshots and read the clipboard'}
INNO_NORMAL = 'can record keystrokes', 'can take screenshots and read the clipboard', 'contains commands to start itself automatically'
INPUT_METHOD = {'immgetcontext', 'immreleasecontext', 'immsetcompositionwindow', 'immsetcompositionfont',
                'immgetcompositionstring', 'immsetopenstatus', 'immgetopenstatus'}
INJECT_START = {'createremotethread', 'createremotethreadex', 'virtualallocex', 'queueuserapc', 'ntunmapviewofsection',
                'zwunmapviewofsection', 'rtlcreateuserthread', 'ntcreatethreadex', 'ntqueueapcthread',
                'ntwritevirtualmemory', 'nwritevirtualmemory'}

_CAN_DO = {rule[1] for rule in API_RULES}
# What a packer leaves behind: one fact in several sentences, and ordinary for a program whose maker signed it.
_IS_PACKED = ('packed/encrypted with ', 'has code sections that can rewrite themselves', 'its code is compressed or encrypted', 'imports almost nothing and hides its real code')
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
    if i - 6 >= lo:
        # Each entry starts with its length, the length of its value and its type. When the value is empty (or only
        # its closing zero), what comes next is the next entry's raw bytes, not text. Only a header that makes sense
        # is believed.
        length, value, typ = struct.unpack_from('<HHH', m, i - 6)
        if value <= 1 and typ <= 1 and 6 + len(k) <= length <= j - i + 6:
            return ''
    end = j
    while end < min(hi, j + 400) and bytes(m[end:end + 2]) != b'\x00\x00':
        end += 2
    return bytes(m[j:end]).decode('utf-16-le', 'replace').strip()


def version_block(m, res_rva, rva2off):
    """Where the program's own version details lie, found the way Windows finds them: through the resource directory
    (type 16), whatever its section is called. (start, end); (0, 0) when the directory has none; None when it could
    not be read."""
    try:
        base = rva2off(res_rva) if res_rva else None
        if base is None:
            return None

        def entries(at):
            named, ids = struct.unpack_from('<HH', m, at + 12)
            return [struct.unpack_from('<II', m, at + 16 + 8 * i) for i in range(named + ids)]

        def pick(items, *best):
            by = dict(reversed(items))
            return next((by[b] for b in best if b in by), items[0][1])
        off = next((o for n, o in entries(base) if n == 16), None)
        if off is None:
            return 0, 0
        for best in ((1,), (0, 0x409)):         # its number, then its language: neutral, else US English, else the first
            if not off & 0x80000000:
                return None
            off = pick(entries(base + (off & 0x7FFFFFFF)), *best)
        rva, size = struct.unpack_from('<II', m, base + off)
        lo = rva2off(rva)
        if off & 0x80000000 or lo is None or size < 6 or lo + 6 > len(m) or not any(bytes(m[lo:lo + 64])):
            return None
        return lo, min(len(m), lo + size)
    except (struct.error, ValueError, IndexError):
        return None


def dotnet_precompiled(m, clr_rva, rva2off):
    """Did the .NET SDK compile this library to machine code ahead of time ("ReadyToRun")? Its .NET header then
    points to a native part."""
    try:
        return any(struct.unpack_from('<II', m, rva2off(clr_rva) + 64))
    except (struct.error, TypeError):
        return False


FUTURE_BUILD = 'build date is in the future (faked or reproducible build)'


def reproducible(m, where, secs):
    """Does the program's list of debugging details have the mark (type 16) that linkers write when the same source always gives the
    same file? The build date is then part of a checksum: half of all such programs were "built" in the future."""
    rva, size = where
    for _, vs, va, rs, rp, _ in secs:
        if va <= rva < va + rs:
            at = rp + rva - va
            return any(bytes(m[i + 12:i + 16]) == b'\x10\0\0\0' for i in range(at, min(at + min(size, 28 * 40), len(m) - 27), 28))
    return False
_BEFORE_NUMBER = re.compile(r'[a-z_]{4,}(?=\d)')


_EMPTY_SCRIPT = re.compile(r'<script(?:\s{1,9}(?:xmlns|type)="[^"<>]{0,60}"){0,3}\s{0,9}(?:/>|>\s{0,99}</script>)')
_CHROME_ELF = {x.encode() for x in ('SetMetricsClientId', 'DrainLog', 'GetApplyHookResult', 'GetUserDataDirectoryThunk', 'SignalChromeElf',
                                    'RegisterLogNotification', 'GetBlockedModulesCount', 'GetInstallDetailsPayload', 'GetHandleVerifier',
                                    'DumpProcessWithoutCrash', 'SignalInitializeCrashReporting', 'DisableHook', 'GetUniqueBlockedModulesCount',
                                    'IsThirdPartyInitialized', 'CrashForException_ExportThunk', 'GetCrashReports_ExportThunk')}


_ELF_LOADS = {x + '.dll' for x in ('kernel32', 'ntdll', 'advapi32', 'dbghelp', 'ole32', 'shell32', 'user32', 'version', 'winmm', 'api-ms-win-core-winrt-l1-1-0')}


def known_library(names, dlls, size):
    """Libraries whose work is to start other programs and prepare them, known by what they offer to others and what they take:
    the one that gives Windows programs the "fork" of Unix (Cygwin's, and MSYS2's in Git for Windows), the start library of
    Chrome in every app built on Chromium, and Python's module for the functions of Windows."""
    names, dlls = set(names), {(x.decode('latin1') if isinstance(x, bytes) else x).lower() for x in dlls}
    if len(names) >= 1500 and size >= 2 * MB and {b'cygwin_internal', b'cygwin_conv_path', b'cygwin_split_path', b'fork', b'vfork'} <= names:
        return 'the library that runs Unix programs on Windows'
    if len(names & _CHROME_ELF) >= 14 and dlls <= _ELF_LOADS:        # (so it cannot reach the internet itself)
        return "the start library of Chromium"
    if len(names) >= 800 and size >= 2 * MB and sum(x.startswith(b'mono_') for x in names) >= 0.9 * len(names) and {b'mono_jit_init', b'mono_runtime_invoke'} <= names:
        return 'the .NET runtime of Unity games'
    if len(names) <= 3 and any(x.startswith(b'PyInit_win32') for x in names) and any(re.fullmatch(r'pywintypes3\d+\.dll', x) for x in dlls) and \
            not dlls & {'ws2_32.dll', 'wininet.dll', 'winhttp.dll', 'urlmon.dll'}:
        return "Python's module for the functions of Windows"
    return ''


_NETWORK = {'ws2_32.dll', 'wininet.dll', 'winhttp.dll', 'urlmon.dll'}


def denoise_library(names, dlls):
    """Intel's open library that removes noise from pictures, unsigned in Blender and other programs for pictures."""
    return bool(names) and sum(b'oidn' in x for x in names) >= 0.5 * len(names) and \
        not {(x.decode('latin1') if isinstance(x, bytes) else x).lower() for x in dlls} & _NETWORK


def cuda_library(names, dlls):
    """One of NVIDIA's libraries for calculating on a graphics card. They come with every AI package for Python, and NVIDIA signs
    only some. What it offers has the name of the library, and it does not reach the internet."""
    named = sum(1 for x in names if re.match(rb'(?:__)?(?:cu(?:da|blas|fft|rand|solver|sparse|dnn|pti)|fftwf?_|nvrtc|nvJitLink|nvjitlink|nvjpeg|npp|\?[^@]+@cask_cu(?:blas|dnn)@@)', x))
    return len(names) >= 20 and named >= 0.9 * len(names) and \
        not {(x.decode('latin1') if isinstance(x, bytes) else x).lower() for x in dlls} & {'ws2_32.dll', 'wininet.dll', 'winhttp.dll', 'urlmon.dll'}


def mono_security(reasons, comp, orig, name):
    """Mono's System.Security.dll, in every game made with Unity, is the library of .NET that offers programs the function to open what
    Windows has encrypted. That counts less there. With any other ability beside it, it counts in full."""
    can = [x for x in reasons if x[0] > 0 and x[1].startswith('can ')]
    if not (comp.startswith('Mono development') and orig.lower() == name.lower() == 'system.security.dll' and len(can) == 1 and 'DPAPI' in can[0][1]):
        return reasons
    return [(x[0] // 5, x[1] + ' (normal for this library of .NET, so it counts less)', x[2]) if x is can[0] else x for x in reasons]


_CUDA_TOOLS = {'ptxas.exe', 'nvlink.exe', 'fatbinary.exe', 'cicc.exe', 'nvdisasm.exe', 'cuobjdump.exe', 'nvprune.exe'}


def cuda_tool(m, name, orig, dlls):
    """One of the tools that make programs for NVIDIA's graphics cards, unsigned in many AI packages for Python (JAX, Triton). It
    has the name it was built with, knows the parts of such a program by name and takes nothing but Windows' own basics."""
    return name.lower() == orig.lower() and name.lower() in _CUDA_TOOLS and \
        {(x.decode('latin1') if isinstance(x, bytes) else x).lower() for x in dlls} <= {'kernel32.dll'} and \
        sum(m.find(x) >= 0 for x in (b'.nv.info', b'.nv.constant', b'.nv.shared', b'.nv.global', b'.nv.callgraph', b'.nv.prototype', b'.nv.compat', b'EIATTR_')) >= 5


def other_version(a, b):
    """Two names of the same library that differ in their version only: cudart64_12.dll, built as cudart64_128_57.dll."""
    if a.endswith('.dll') and b.endswith('.dll') and len(re.sub(r'\d', '', a)) >= 8 and re.sub(r'\d', '', a) == re.sub(r'\d', '', b):
        return True                             # glfw.dll, built as glfw3.dll; SDL2_ttf.dll, built as SDL_ttf.dll
    a, b = (_BEFORE_NUMBER.match(x) if x.endswith('.dll') else None for x in (a, b))
    return bool(a and b and a.group() == b.group())


def asm_tables(secs, entry, size_code, imports):
    """Is .rodata only a small block of number tables? The assembler that the video and sound libraries of FFmpeg use (NASM)
    does not know a section of that name in a Windows program, and so marks it as code that can be changed. Then the program
    starts in an ordinary, far larger section of code, and the linker's own sections come behind the tables: what is added
    to a finished program lies at its end."""
    rows = [(va, vs, rs, ch) for nm, vs, va, rs, rp, ch in secs if nm == b'.rodata']
    main = [(rs, ch) for nm, vs, va, rs, rp, ch in secs if nm == b'.text' and va <= entry < va + rs]
    if len(rows) != 1 or len(main) != 1:
        return False
    (va, _, small, _), (code, rights) = rows[0], main[0]
    return entry > 0 and not rights & 0x80000000 and small * 20 <= code and size_code >= code and imports > va


SECTIONS_MAX = 2048                     # (Windows XP took 96; today it is what fits into the header)


def file_place(rp, section_align):
    """Where in the file Windows takes a section from: it rounds the stated place down to 512 bytes, except in programs that are
    laid out in memory as they are in the file. A place that is a little too high misleads whoever takes it at its word."""
    return rp & ~0x1FF if section_align >= 0x1000 else rp


def old_format(data):
    """Is this a whole program, library or font of 16-bit Windows ("NE")? Its tables have to lie inside the file, in order."""
    if len(data) < 0x80:
        return False
    e = struct.unpack_from('<I', data, 0x3c)[0]
    if not 0x40 <= e <= len(data) - 64 or bytes(data[e:e + 2]) != b'NE':
        return False
    segments, resources, names = struct.unpack_from('<HHH', data, e + 0x22)
    return 64 <= segments <= resources <= names and e + names <= len(data)


def analyze_pe(r, m, size, truncated=False, packed_in=False):
    """packed_in: the program lies inside an archive or an installer, not in a folder of its own."""
    d, before = r['details'], {x[1] for x in r['reasons']}
    try:
        e = struct.unpack_from('<I', m, 0x3c)[0]
        if old_format(m):
            d['type'] = 'program or font of 16-bit Windows'         # (Windows 10 and 11 of today cannot start one)
            return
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
        for i in range(min(nsec, SECTIONS_MAX)):
            s = so + 40 * i
            nm = bytes(m[s:s + 8]).rstrip(b'\x00')
            vs, va, rs, rp = struct.unpack_from('<IIII', m, s + 8)
            ch = struct.unpack_from('<I', m, s + 36)[0]
            secs.append((nm, vs, va, rs, file_place(rp, struct.unpack_from('<I', m, opt + 32)[0]), ch))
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
                if reproducible(m, dirs[6], secs):              # (the linker says itself that it put a checksum there)
                    d['built'] = 'not said (a reproducible build)'
                else:
                    add(r, 4, FUTURE_BUILD)
        except (OverflowError, OSError, ValueError):
            pass
    if driver and packed_in:                    # every hardware maker's download has one: that is where drivers come from
        add(r, 5, 'is a kernel driver: once installed, it has full control of Windows')
    elif driver and user_writable(r['path']) and not of_a_container(r['path']):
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
            else:                               # (only of code does it matter how random it looks)
                ent = entropy(sample(m, rp, n)) if ch & 0x20000000 else 0
            if ch & 0x20000000 and ent > 7.2:
                hi.append(name)
        if ch & 0x80000000 and ch & 0x20000000:
            wx.append(nm.decode('latin1', 'replace') or '?')
    if '.rodata' in wx and asm_tables(secs, entry, size_code, dirs[1][0]):
        wx, hi = [x for x in wx if x != '.rodata'], [x for x in hi if x != '.rodata']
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
        if cert_sz and (cert_off > max(size, end_img) + 8           # (up to there only the signature is gone, as when somebody took it off)
                        or end_img <= cert_off < size < cert_off + cert_sz - 8):         # (it ends in the middle of its signature)
            missing = cert_off + cert_sz - size
            d['missing at the end'] = human(missing)
            add(r, 0, f'is cut off: the last {human(missing)} are missing, its signature with them or a part of it - download it again from its maker')
        elif cert_sz and cert_off >= end_img:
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
                add(r, 6, f'carries {human(overlay)}' + AFTER_IT)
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
        lists = []
        for i in range(512):
            if off is None:
                break
            oft, _, _, namerva, ft = struct.unpack_from('<IIIII', m, off + 20 * i)
            if not (oft or namerva or ft):
                break
            lists.append((namerva, oft or ft))
        # libraries that are loaded only when one of their functions is called for the first time have a list of their own
        off = rva2off(dirs[13][0]) if dirs[13][0] else None
        base = struct.unpack_from('<I', m, opt + 28)[0]
        for i in range(512):
            if off is None or off + 32 * i + 32 > len(m):
                break
            kind, namerva, _, iat, names = struct.unpack_from('<IIIII', m, off + 32 * i)
            if not namerva or not names:
                break
            lists.append((namerva, names) if kind & 1 else (namerva - base & 0xFFFFFFFF, names - base & 0xFFFFFFFF))
        for namerva, names in lists:
            dlls.append(cstr(rva2off(namerva)).decode('latin1').lower())
            t = rva2off(names)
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
    net = None
    if dotnet and not truncated and not r['no_code']:       # its code tells what it does (netcode.py), its table of imports does not
        import netcode
        net = netcode.read(m)
        if net and is_dll and len(net.calls) > 400:         # only a list of the functions of Windows, for other programs to use
            net = None
        funcs |= net.calls if net else set()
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
    # an input method, which is work no key recorder does. Those two reasons count a third there (with half, every unsigned
    # game or editor from the internet was Medium).
    text_window = not is_dll and own_window and len(INPUT_METHOD & anyform) >= 3
    # A debugging tool starts another program, steps through it and changes its memory. It works through Windows's
    # debugging calls and has none of the calls that start code inside a program that is already running.
    debugger = {'waitfordebugevent', 'continuedebugevent'} <= anyform and not INJECT_START & anyform
    engine = any(nm == b'CPADinfo' for nm, *_ in secs) and \
        (chromium_library if is_dll else chromium_engine)(export_names(m, dirs[0][0], rva2off, cstr), size)
    if engine:
        d['built on'] = r['engine'] = engine
    # .NET's runtime as a library of its own. The one built into a single-file app is judged the same way.
    clr = is_dll and size >= 3 * MB and {b'coreclr_initialize', b'coreclr_execute_assembly'} <= set(export_names(m, dirs[0][0], rva2off, cstr))
    lib = is_dll and exports and len(anyform & API_RULES[0][2]) >= API_RULES[0][3] and \
        known_library(export_names(m, dirs[0][0], rva2off, cstr), dlls, size)
    if lib:
        d['is'] = lib
        if wx == ['.autoloa']:                  # (there it writes down where Windows' functions are, when they are first used)
            r['reasons'] = [x for x in r['reasons'] if not x[1].startswith('has code sections that can rewrite themselves')]
    for pts, text, names, need in API_RULES:
        if len(anyform & names) >= need:
            if lib and text.startswith(('can write code into other running programs', 'checks whether it is being watched')):
                pts, text = pts // 2, text + f' (normal for {lib}, so it counts less)'
            if toolkit and text in TOOLKIT_NORMAL:
                pts, text = pts // 3, text + ' (normal for a window toolkit library, so it counts less)'
            elif text_window and text in TOOLKIT_NORMAL:
                pts, text = pts // 3, text + ' (normal for a program with a text window of its own, so it counts less)'
            elif debugger and text.startswith('can write code into other running programs'):
                pts, text = pts // 2, text + ' (normal for a debugging tool, so it counts less)'
            elif (bundle or host or clr) and text in RUNTIME_NORMAL:
                pts, text = pts // 2, text + ' (normal for the .NET runtime' + (', so it counts less)' if clr else
                                                                                ' built into single-file apps, so it counts less)')
            elif engine and text in ENGINE_NORMAL:
                pts, text = pts // 2, text + ' (normal for the browser engine built into this program, so it counts less)'
            add(r, pts, text)
    if net:
        import coderules as C
        if net.part:
            d['code checked'] = 'the most telling part of it (a very large program)'
        for pts, text in C.net_signs(net):
            add(r, pts, text)
        if net.commands:
            text = '\n'.join(net.commands)
            rate_code(r, text)
            handed_signs(r, text)
            C.once(r)
    # strings
    blob = bytes(m[:min(str_end, STR_NEAR)]).lower()
    far = set()
    listed = {n for rule in STR_RULES for n in rule[2]} | {x.encode() for x in IOCS['strings']}
    near = words_in(blob, PUP_WORDS | listed)
    if str_end > STR_NEAR:                          # a very large program: the rest is searched a piece at a time
        far = far_hits(m, STR_NEAR, min(str_end, STR_FAR), listed)
        if str_end > STR_FAR:                       # said in the details; finalize() decides whether it matters
            r['text_cut'] = True
            d['text checked'] = f'the first {human(STR_FAR)} of {human(str_end)}'
    for pts, text, needles, need in STR_RULES:
        hits = contains_any(blob, needles, near)
        hits += [n.decode('latin1') for n in needles if n in far and n.decode('latin1') not in hits]
        if (bundle or host or clr) and hits == ['amsiscanbuffer']:
            continue                                # the .NET runtime asks antivirus (AMSI) to check what it loads
        if len(hits) >= need:
            add(r, pts, f'{text} ({", ".join(hits[:3])})')
    pup_checks(r, blob, near)
    # .NET and many other programs keep their text as UTF-16. (words_in() knows that form of plain English letters only.)
    iocs = [s for s in IOCS['strings'] if s.encode() in near or s.encode() in far
            or not s.isascii() and s.encode('utf-16-le') in blob]
    if iocs:
        add(r, 45, f'contains text found in malware samples ({", ".join(iocs[:3])})', True)
    if engine and (is_dll or engine == 'Electron'):
        # (The code of an Electron app is in files of its own and counts in full, see electron_checks. The program is the engine,
        # the same in thousands of apps. A 'Chromium' program is known by less, so there only ENGINE_NORMAL counts half.)
        what = 'that this library is' if is_dll else 'built into this program'
        r['reasons'] = [(p // 5, t.split(' (normal for')[0] + f' (normal for the browser engine {what}, so it counts less)', h)
                        if p > 0 and not h and t.startswith(BROWSER_NORMAL) else (p, t, h) for p, t, h in r['reasons']]
    # version info
    rs_lo, rs_hi = 0, 0
    for nm, vs, va, rs, rp, ch in secs:
        if nm == b'.rsrc':
            rs_lo, rs_hi = rp, min(len(m), rp + rs)
    block = version_block(m, dirs[2][0], rva2off)
    # When an app is published ahead-of-time compiled, the SDK rewrites the Microsoft libraries it uses: their name
    # stays and their signature goes. It puts the version details outside .rsrc. Not a claim to be Microsoft.
    rebuilt = block and not rs_lo <= block[0] < rs_hi and dotnet and is_dll and \
        dotnet_precompiled(m, dirs[14][0], rva2off)
    if block:                                       # else: a damaged directory, so any version text in .rsrc is taken
        rs_lo, rs_hi = block
    if rs_hi or block:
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
            d['company'] = comp[:80]
            if not rebuilt:
                r['company'] = comp[:80]
        # What Visual Studio fills in as the company by itself on some PCs. Microsoft's own files say "Microsoft Corporation".
        r['filled_in'] = comp == 'Microsoft' and dotnet and is_dll and bool(prod) and not re.search(r'microsoft|windows|office|\.net|\bsystem', f'{prod} {desc} {orig}', re.I)
        if dotnet and is_dll:
            r['reasons'] = mono_security(r['reasons'], comp or '', orig or '', r.get('name') or '')
        r['cuda'] = not is_dll and comp == 'NVIDIA Corporation' and (prod or '').startswith('NVIDIA CUDA ') and cuda_tool(m, r.get('name') or '', orig or '', dlls) or \
            is_dll and (comp == 'NVIDIA Corporation' and (prod or '').startswith('NVIDIA CUDA ') and
                                cuda_library(export_names(m, dirs[0][0], rva2off, cstr), dlls) or
                                (comp or '').startswith('Intel') and 'Open Image Denoise' in (prod or '') and
                                denoise_library(export_names(m, dirs[0][0], rva2off, cstr), dlls))
        if prod:
            d['product'] = prod[:80]
        if desc:
            d['description'] = desc[:80]
        if orig:
            d['original name'] = orig[:80]
            on, fn = orig.lower(), r['name'].lower()
            if on.endswith(('.exe', '.dll')) and os.path.splitext(on)[0] not in fn and \
                    os.path.splitext(on)[0].replace(' ', '') not in fn.replace(' ', '') and not fn.startswith('~') and not other_version(on, fn) and \
                    not (on == 'jnidispatch.dll' and re.fullmatch(r'jna\d{1,25}\.dll', fn) and
                         sum(x.startswith(b'Java_com_sun_jna_') for x in export_names(m, dirs[0][0], rva2off, cstr)) >= 40):
                add(r, 5, f'was renamed (built as "{orig}")')
                if on in SYSTEM_PROC_NAMES or on in ('psexec.exe', 'procdump.exe', 'nc.exe', 'rclone.exe', 'anydesk.exe'):
                    add(r, 25, f'is a renamed copy of "{orig}" - attackers sometimes rename tools to avoid detection')
        if not (comp or prod or desc) and not is_dll and not bundle and not host:
            add(r, 4, 'has no product or company information')
    if bytes(m[0x30:0x34]) == b'InUn' and not truncated and len(m) == size:
        import setups
        # Inno Setup's own program shows and does these three things in every setup. With any other sign in it they count in full.
        # (A third and not a half: while it works it runs as a copy in the Temp folder, which counts as well.)
        mine = [x for x in r['reasons'] if x[0] > 0 and x[1] not in before and x[1] != 'has no product or company information']
        if mine and all(x[1].startswith(INNO_NORMAL) for x in mine) and setups.uninstaller(m, pe_image_end(m)):
            d['installer'] = 'uninstaller made with Inno Setup'
            r['reasons'] = [(x[0] // 3, x[1] + ' (normal for an uninstaller made with Inno Setup, so it counts less)', x[2]) if x in mine else x
                            for x in r['reasons']]


# ----------------------------------------------------------------------------- scripts, shortcuts, documents
# Ellis's own installed files: Aegis does not judge the running copy of Ellis (an unsigned, packed Python program
# looks much like the packed malware the model learned from). Every other check still applies to them.
def built():
    """Is this the built app? Its engine is a copy of python.exe named ellis-engine.exe, which does not set sys.frozen
    (only the one-file builds before 1.7.0 did)."""
    return bool(getattr(sys, 'frozen', False)) or os.path.basename(sys.executable or '').lower() == 'ellis-engine.exe'


OWN_DIR = os.path.normcase(os.path.dirname(os.path.abspath(sys.executable))) if built() else None
# Since 1.7.0 the window (Ellis.exe) and the engine are two programs in two folders, and the rule above only covered
# the engine's: Ellis.exe itself got "Aegis: 70.9% similar to malware" in its details. The window names its own file
# when it starts the engine.
OWN_UI = os.path.normcase(os.path.abspath(os.environ['ELLIS_UI_EXE'])) if os.environ.get('ELLIS_UI_EXE') else None


def own_file(path):
    """Is this one of the running Ellis's own program files (not something inside an archive)?"""
    if not path or '!' in path:
        return False
    p = os.path.normcase(os.path.abspath(path))
    return bool(OWN_DIR and os.path.dirname(p) == OWN_DIR) or bool(OWN_UI and p == OWN_UI)


# The engine is installed as readable files, and its rules are full of the very words they look for: a Full scan rated
# Ellis's own engine.py Critical. Ellis.exe hands the engine the SHA-256 of each text file it carries inside itself, so
# the list cannot be changed by editing the folder. {'yara_rules/ellis.yar': sha256}; empty when run from source.
OWN_APP = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(__file__))))
OWN_TEXT = {}


def set_own_text(listing):
    """Takes the list Ellis.exe made (JSON). Anything that is not such a list counts as none."""
    try:
        d = json.loads(listing or '{}')
        d = {os.path.normcase(os.path.normpath(k)): v.lower() for k, v in d.items() if re.fullmatch(r'(?i)[0-9a-f]{64}', v)}
    except (ValueError, TypeError, AttributeError):
        d = {}
    OWN_TEXT.clear()
    OWN_TEXT.update(d)


def own_text(path, data, sha256):
    """Is this one of the running engine's own text files, in its place and exactly as it was released? Only the rules
    that read its text are left out then: a changed file, an added file or a copy elsewhere is checked like any other."""
    if not sha256 or sha256 not in OWN_TEXT.values():
        return False
    try:
        rel = os.path.relpath(os.path.normcase(os.path.realpath(plain(path))), OWN_APP)
    except (OSError, ValueError):                   # e.g. on another drive
        return False
    # what was read just now, not only the remembered fingerprint
    return OWN_TEXT.get(rel) == hashlib.sha256(data).hexdigest()


# Files that name a large maker and carry no signature, but were compared byte for byte with the copy in the maker's or the
# project's own place. Only exactly these files are meant, and only that one doubt is dropped: threat lists, Defender and
# every other rule count as always. {size: (SHA-256, what it is)}
KNOWN_FILES = {
    # beside github.com/electron/windows-installer (vendor folder, 5.4.0), and so in many projects made with Electron
    1664000: ('61704f7dbe233980992f2a00ef9baacf64a8b157d688a4a4be6b7a2eaea02828', 'NuGet 2.8.3, as it comes with electron-winstaller'),
}


def known_file(data, size):
    """What this file is, if it is one of KNOWN_FILES. Worked out from what was read just now."""
    sha, what = KNOWN_FILES.get(size, ('', ''))
    return what if sha and hashlib.sha256(data).hexdigest() == sha else ''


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
        r['looks'] = p
        r['despite_signature'] = aegis.despite_signature(p)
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

    def only(op, av):
        """All that this part can be, when that is a few plain texts, else None."""
        if op is sc.LITERAL:
            return {chr(av)}
        if op is sc.SUBPATTERN and not (av[1] or av[2]):
            return row(av[3])
        if op is sc.BRANCH:
            ways = [row(x) for x in av[1]]
            if all(x is not None for x in ways):
                return set().union(*ways)

    def row(seq):
        out = {''}
        for op, av in seq:
            more = only(op, av)
            if more is None or len(out) * len(more) > 32:
                return None
            out = {a + b for a in out for b in more}
        return out

    def need(seq):
        best, run = None, {''}

        def end_run():
            nonlocal best, run
            if '' not in run:
                best = better(best, frozenset(run))
            run = {''}
        for op, av in seq:
            more = only(op, av)
            if more is not None:                    # (parts that stand side by side are one piece: "i(?:wr|rm)" is "iwr" or "irm")
                if len(run) * len(more) > 32:
                    end_run()
                if len(more) <= 32:
                    run = {a + b for a in run for b in more}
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


_BLANKS = 100                                       # as long as a run of blanks can be for spots()
_NO_BLANK = re.compile(r'\S')
SPOTS_FROM = 64 * KB                                # a shorter text is searched as fast without
APART_FROM = 2 * KB                                 # the same for the parts of one pattern (present)


def widest(pattern):
    """Speed only. (the most letters one match of the regex can have, whether that is only so in a text without long runs of
    blanks), or None when there is no small limit (or it looks ahead too far to be asked about a part of the text)."""
    try:
        from re import _parser as sp, _constants as sc
    except ImportError:                             # Python before 3.11
        import sre_parse as sp, sre_constants as sc
    try:
        tree = sp.parse(pattern)
    except Exception:
        return None
    one = {sc.LITERAL, sc.NOT_LITERAL, sc.ANY, sc.IN, sc.CATEGORY}
    repeats = {sc.MAX_REPEAT, sc.MIN_REPEAT} | ({sc.POSSESSIVE_REPEAT} if hasattr(sc, 'POSSESSIVE_REPEAT') else set())
    never, blanks = 10 ** 9, []

    def width(seq):
        n = 0
        for op, av in seq:
            if op in one:
                n += 1
            elif op is sc.BRANCH:
                n += max(width(x) for x in av[1])
            elif op is sc.SUBPATTERN:
                n += width(av[3])
            elif op in repeats:
                blank = list(av[2]) in ([(sc.IN, [(sc.CATEGORY, sc.CATEGORY_SPACE)])], [(sc.LITERAL, 32)])
                if blank and av[1] > _BLANKS:
                    blanks.append(1)
                n += min(av[1], _BLANKS) if blank else never if av[1] is sc.MAXREPEAT else av[1] * width(av[2])
            elif hasattr(sc, 'ATOMIC_GROUP') and op is sc.ATOMIC_GROUP:
                n += width(av)
            elif op in (sc.ASSERT, sc.ASSERT_NOT):
                n += never if av[0] > 0 and width(av[1]) > 500 else 0
            elif op is not sc.AT:                   # a reference to a group: as long as that was
                n += never
        return n
    n = width(tree)
    return (n, bool(blanks)) if n <= 5000 else None


def branches(pattern):
    """Speed only. The patterns a|b|c consists of: it is in a text exactly when one of them is. Only [pattern] when it is no such
    row, or when a part could mean something else without the others (flags, references to groups)."""
    parts, start, i, deep = [], 0, 0, 0
    while i < len(pattern):
        c = pattern[i]
        if c == '\\':
            if pattern[i + 1:i + 2].isdigit():
                return [pattern]
            i += 1
        elif c == '[':                              # (a ] right at the start of a class is one of its letters)
            i += 2 if pattern[i + 1:i + 2] == '^' else 1
            i += pattern[i:i + 1] == ']'
            while i < len(pattern) and pattern[i] != ']':
                i += 2 if pattern[i] == '\\' else 1
        elif c == '(':
            deep += 1
            if pattern[i + 1:i + 2] == '?' and pattern[i + 2:i + 3] not in (':', '=', '!', '<', '>'):
                return [pattern]
        elif c == ')':
            deep -= 1
        elif c == '|' and not deep:
            parts.append(pattern[start:i])
            start = i + 1
        i += 1
    return parts + [pattern[start:]]


_NEEDED, _WIDEST, _BRANCHES = {}, {}, {}


def _places_of(x, t, seen):
    """Where this plain text is (no more than about 5,000 places). Many rules need the same words, so `seen` keeps it."""
    at = seen.get(('of', x))
    if at is None:
        at, i = [], t.find(x)
        while i >= 0 and len(at) <= 5000:
            at.append(i)
            i = t.find(x, i + 1)
        seen['of', x] = at
    return at


def spots(rx, t, seen, least=None):
    """Speed only. [(start, stop, last place where a match can start)]: the parts of a long text that hold every match of the
    regex, because each match has one of its plain pieces in it (needed_literals) and is not longer than widest(). None when
    that cannot be said, or would save nothing. least: how long the text has to be for that."""
    if seen is None or len(t) < (SPOTS_FROM if least is None else least):
        return None
    key = rx.pattern
    lits, wide = _NEEDED.get(key, 0), _WIDEST.get(key, 0)
    if lits == 0:
        lits = _NEEDED[key] = needed_literals(key)
    if wide == 0:
        wide = _WIDEST[key] = widest(key)
    if not lits or not wide:
        return None
    wide, tidy = wide
    if tidy and 'blanks' not in seen:
        seen['blanks'] = has_run(t, _BLANKS, _NO_BLANK)
    if tidy and seen['blanks']:
        return None
    ahead = 600 if '(?=' in key or '(?!' in key else 2             # (what a match looks at behind its end)
    at, most = [], min(5000, len(t) // (3 * wide + 2 * ahead + 100))
    for x in lits:
        if ('of', x) not in seen and t.count(x) > most:             # (speed only: they need not be looked for one by one)
            return None
        at += _places_of(x, t, seen)
        if len(at) > most:
            return None
    out = []
    for i in sorted(at):
        a, b = max(i - wide, 0), min(i + wide + ahead, len(t))
        if out and a <= out[-1][1]:
            out[-1][1:] = b, i
        else:
            out.append([a, b, i])
    return out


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
    if lits is None:
        hit = True
    elif seen is not None and len(t) >= SPOTS_FROM:
        hit = any(_has(x, t, seen) for x in lits)
    else:
        hit = any(x in t for x in lits)
    if hit and len(t) < APART_FROM:
        hit = rx.search(t) is not None
    elif hit:
        # Each part of a|b|c by itself: most of them have no plain piece in the text, and the others only in a few places.
        row = _BRANCHES.get(key)
        if row is None:
            row = _BRANCHES[key] = [re.compile(x) for x in branches(key)] if rx.flags == re.UNICODE else [rx]
        own = {} if seen is None else seen
        hit = any(_in_text(x, t, own) for x in row)
    if seen is not None:
        seen[key] = hit
    return hit


_ALL_PIECES = []


def _all_pieces():
    """The plain pieces (from four letters on) that the rules for scripts ask for, as text and as bytes."""
    if not _ALL_PIECES:
        import coderules as C
        every = SCRIPT_RULES + [DOWNLOAD_AND_STARTS, (0, '', SCRIPT_FETCHED), *C.RULES, *C.PY_RULES, *C.JS_RULES]
        words = frozenset(x for *_, rx in every for way in _gate(rx) for _, lits in way for x in lits if len(x) >= 4 and x.isascii())
        _ALL_PIECES.append((words, frozenset(x.encode() for x in words)))
    return _ALL_PIECES[0]


_NO_WORDS = frozenset(), frozenset()


def _one_pass(t, seen):
    """(the plain pieces that were looked for all at once, those of them that are in the text). Looking for each of 900 took a
    third of the time of a long script. Not for a short text or the first few questions about one, and nothing without YARA: then
    each piece is looked for by itself."""
    got = seen.get(('words',))
    if got is None:
        if len(seen) * len(t) < 40_000 or len(t) < 1000:
            return _NO_WORDS
        got = None
        try:
            import yararules
            asked, words = _all_pieces()
            got = yararules.words_in(t.encode('utf-8', 'surrogatepass'), words, False)
        except Exception:
            pass
        got = seen['words',] = _NO_WORDS if got is None else (asked, frozenset(x.decode() for x in got))
    return got


def _has(x, t, seen):
    """x in t, for a plain text; `seen` keeps the answer."""
    asked, found = _one_pass(t, seen)
    if x in asked:
        return x in found
    hit = seen.get(('in', x))
    if hit is None:
        hit = seen['in', x] = x in t
    return hit


def _in_text(rx, t, seen):
    """For present(): rx.search(t) is not None, looked for only where the plain pieces are."""
    key = rx.pattern
    lits = _NEEDED.get(key, 0)
    if lits == 0:
        lits = _NEEDED[key] = needed_literals(key)
    if lits is not None and not any(_has(x, t, seen) for x in lits):
        return False
    parts = spots(rx, t, seen, APART_FROM)
    return rx.search(t) is not None if parts is None else any(rx.search(t, a, b) for a, b, _ in parts)


class Near:
    r"""Pattern, then within `gap` characters another pattern, and so on: Near(a, (300, 'line'), b, (600, 'any'), c).

    A regex like a[^\n]*b or a[\s\S]{0,600}?b retries the whole gap from every `a`, so a file that repeats `a`
    a million times on one line takes minutes. Here each pattern is found once over the whole text and the gaps are
    checked with a binary search, so the time grows only with the size of the text. Gap kinds: 'any' (anything),
    'line' (no line break) and 'url' (no space or quote)."""
    _BREAKS = {'line': re.compile(r'\n'), 'url': re.compile(r'[\s"\']'), 'any': None}
    # Long patterns. One search of a large text for one of these holds up every other thread for seconds, so they are
    # tried place by place, and only close behind what the chain has found so far.
    slow = set()

    def __init__(self, *parts, first=0):
        self.parts = [re.compile(x) for x in parts[::2]]
        self.steps = [re.compile('(?=(' + x + '))') for x in parts[::2]]
        self.gaps = list(parts[1::2])
        self.plain = [re.compile(x) for x in parts[::2]]        # the same patterns without the look-ahead
        self.plain.insert(0, self.plain.pop(first))             # (speed only: the rarest is looked for before the others)

    def search(self, t, seen=None):
        # Speed only: a chain can be found only if every one of its patterns is somewhere in the text, and present()
        # answers that many times faster than the look-ahead scan below. Many chains share a pattern, so `seen`
        # (one dict per text) remembers each answer. Nearly all ordinary scripts stop here.
        for rx in self.plain:
            if rx.pattern not in self.slow and not present(rx, t, seen):
                return False
        seen = {} if seen is None else seen

        def places(step, rx):                   # (several chains share a pattern: `seen` keeps where it was found, too)
            key = 'at', step
            found = seen.get(key)
            if found is None:
                near = spots(rx, t, seen, APART_FROM)
                if near is None:
                    found = [(m.start(), m.end(1)) for m in step.finditer(t)]
                else:
                    found = [(m.start(), m.end(1)) for a, b, last in near for m in step.finditer(t, a, b) if m.start() <= last]
                if len(found) < 100000:
                    seen[key] = found
            return found

        def places_behind(rx, ends, gap):       # as places, but only what can start at most `gap` after one of `ends`
            found, done, match = [], -1, rx.match
            for e in ends:
                for n in range(max(done + 1, e // 512), min(e + gap, len(t)) // 512 + 1):
                    key = 'near', rx, n
                    if key not in seen:
                        seen[key] = [(i, m.end()) for i in range(n * 512, min(n * 512 + 512, len(t) + 1)) if (m := match(t, i))]
                    found += seen[key]
                    done = n
            return found
        cur = sorted({e for _, e in places(self.steps[0], self.parts[0])})
        for (gap, kind), step, rx in zip(self.gaps, self.steps[1:], self.parts[1:]):
            if not cur:
                return False
            found = places_behind(rx, cur, gap) if rx.pattern in self.slow else places(step, rx)
            starts = [a for a, _ in found]
            brk, nxt = self._BREAKS[kind], set()
            for e in cur:
                i = bisect.bisect_left(starts, e)       # the nearest next match after e, if close enough
                if i < len(starts) and starts[i] - e <= gap and not (brk and brk.search(t, e, starts[i])):
                    nxt.add(found[i][1])
            cur = sorted(nxt)
        return bool(cur)


_GATES, _WORD_SETS = {}, {}


def _gate(rx):
    """For rule_hit(): [[number of a set of plain pieces, the pieces], ...] for each way in which a rule can be met. Each match has
    one piece of every set in it (needed_literals), so a way with a set of which nothing is in the text is out."""
    out = []
    for x in rx if isinstance(rx, tuple) else (rx,):
        if isinstance(x, tuple):
            out += _gate(x)
            continue
        sets = []
        # (every pattern of a chain has to be in the text, and of coderules.Every and its kinds, which have only `parts`)
        for part in getattr(x, 'plain', x.parts) if isinstance(x, Near) else (re.compile(x),):
            lits = None if part.pattern in Near.slow else needed_literals(part.pattern)
            if lits:
                sets.append((_WORD_SETS.setdefault(tuple(lits), len(_WORD_SETS)), tuple(lits)))
        out.append(sets)
    return out


def _may_hit(rx, t, seen):
    """Speed only: False when rule_hit() is sure to say no, seen from the plain pieces alone."""
    ways = _GATES.get(id(rx))
    if ways is None or ways[0] is not rx:                   # (the rule itself is kept, so its id stays its own)
        ways = _GATES[id(rx)] = rx, _gate(rx)
    for sets in ways[1]:
        for n, lits in sets:
            hit = seen.get(n)
            if hit is None:
                hit, (asked, found) = False, _one_pass(t, seen) if len(t) >= 1000 else _NO_WORDS
                if asked:
                    hit = not found.isdisjoint(lits) or any(x not in asked and x in t for x in lits)
                else:
                    for x in lits:
                        if x in t:
                            hit = True
                            break
                seen[n] = hit
            if not hit:
                break
        else:
            return True
    return False


def rule_hit(rx, t, seen=None):
    """Whether one SCRIPT_RULES pattern (a regex, a Near chain, or a tuple of either) is found in the text. `seen` is
    an optional dict kept for one text, so a pattern shared by several chains is looked for once (Near.search)."""
    if seen is not None and (len(t) < SPOTS_FROM or _one_pass(t, seen)[0]) and not _may_hit(rx, t, seen):
        return False
    if isinstance(rx, tuple):
        return any(rule_hit(x, t, seen) for x in rx)
    return rx.search(t, seen) if isinstance(rx, Near) else present(re.compile(rx), t, seen)


L, A = (300, 'line'), (600, 'any')
_RUNS = (r'\biex\b|invoke-expression|start-process|\.run\b|shellexecute|rundll32|regsvr32|msiexec|\.exe\b|\bexec\s*\(|'
         r'subprocess|os\.system|child_process|\|\s{0,20}(iex|sh|bash|cmd)')
# (an iwr or irm with a bar right behind it fetches nothing: that is an item of a list of command names, as in the syntax
# highlighters Prism and highlight.js)
_DL = (r'downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\b(?:iwr|irm)\b(?!\|)|net\.webclient|'
       r'start-bitstransfer')
# (curl and wget as words of their own: "docUrl =" is no download)
_CURL, _WGET = r'curl(?<![a-z0-9_]curl)(\.exe)?\s', r'wget(?<![a-z0-9_]wget)\s'
_DL_ANY = _DL + '|' + _CURL + '|' + _WGET + r'|urllib\.request|requests\.get|urlretrieve'
_PROG_EXT = r'\.(exe|msi|ps1|bat|cmd|vbs|hta|dll|scr)\b'
_PROG_URL = r'https?://[^\s"\'<>]{1,300}' + _PROG_EXT
# A script that only contains a download somewhere and starts a program somewhere else (a build script that fetches a
# zip and later runs the compiler, a data loader that calls a tool) is everyday code. It gets a few points, not the
# 25 of the rule below, which wants the download and the run tied together.
DOWNLOAD_AND_STARTS = (10, 'downloads from the internet and also starts programs', (
    Near(_DL + r'|bitsadmin[^\n]{0,30}/transfer|certutil[^\n]{0,40}-urlcache|msxml2\.(server)?xmlhttp|'
         r'winhttp\.winhttprequest|urllib\.request|requests\.get', A, _RUNS),
    Near(_CURL, L, r'https?:', A, _RUNS),
    Near(_WGET, L, r'https?:', A, _RUNS)))
# For a program that is downloaded: what runs it, or has it run later. The name of a program counts only where a command
# starts, or right after a word that starts one. Anywhere else it may be the file the download is saved to, or the next
# download ("curl.exe -o tool.exe https://..." runs nothing). A download tool is no such program, unless it lies in a folder
# for temporary or shared files.
_PROG_NAME = (r'(?!["\']?(?:https?:|ftp:|//))(?:"[^"\n]{1,250}\.(?:exe|scr|msi|bat|cmd)"|\'[^\'\n]{1,250}\.(?:exe|scr|msi|bat|cmd)\'|'
              r'[\w%$.\\/][^\s"\'|&;<>=?,(){}]{0,250}\.(?:exe|scr|msi|bat|cmd)\b)')
# (Speed: it is looked at only where the name of a program stands, and what follows a shell is searched once, not again
# for every folder in front of it: '/cmd.exe{{' over and over would take minutes.)
_FOLDER = r'(?:[^\s"\'|&;<>]{0,200}[\\/])?'
_FETCHER = (r'(?=' + _PROG_NAME + r')(?!["\']?(?![^\s"\'|&;<>]{0,200}(?:te?mp|appdata|public)%?[\\/])(?:'
            + _FOLDER + r'(?:curl|wget|aria2c|certutil|bitsadmin)\.exe\b|'
            r'(?>' + _FOLDER + r'(?:powershell|pwsh|cmd)\.exe\b)[^\n;&|]{0,300}?(?=[cdinsw])(?:' + _DL + r'|(?<![a-z0-9_])(?:curl|wget)\b)))')
_PROGRAM = _FETCHER + _PROG_NAME
_NO_ITEM = r'(?!["\']?\s{0,5}[,:=+\]]|["\']\})'                 # not an item of a list
_NO_LIST = r'(?!["\']?\))' + _NO_ITEM                            # ...or the last argument of a call
_WORD = r'(?:"[^"\n]{0,200}"|[^\s"(]{1,200}+)'
# (the spaces of one line: with line breaks among them, every blank line of a text full of them was read 20 times over)
_INDENT = r'[^\S\n]{0,20}+'
_STARTS = (r'\biex\b|start-process|\bsaps\b|\.run\b|shellexecute|rundll32|regsvr32|msiexec|\bexec\s*\(|subprocess|child_process|'
           r'\bos\.(?:system|execute|startfile|popen|exec|spawn)|\bio\.popen|\bspawn(?:sync)?\s*\(|\bexec(?:file|sync|filesync)\s*\(|'
           r'\|\s{0,20}(?:iex|sh|bash|cmd)\b|invoke-(?:expression|item|command|wmimethod|cimmethod)|win32_process|'
           r'\bpopen\s{0,5}\(|\bstartfile\s{0,5}\(|(?<![\w.])system\s{0,5}\(|(?<![\w.])call\s{0,5}\(\s{0,5}[\["\']|\bwinexec\b|'
           r'\bcreateprocess|\bpcalua\b|\bshell\s{1,5}(?:environ|\w{1,40}\s{0,3}&)|shell\.application["\')]{1,3}\.open\b|'
           r'process\s{1,5}call\s{1,5}create|process\]?(?:::|\.)start\b|startinfo\b|\.exec\b|\brunas\b|\bshell\s{0,5}[("]|'
           r'\brun(?:wait)?\s{0,5}\(|\n' + _INDENT + r'run(?:wait)?[\s,]{1,5}["\'%\w@]|'
           r'\bschtasks\b|scheduledtask|currentversion[\\/]{1,2}run|new-service\b|\bsc(?:\.exe)?\s{1,5}create\b|'
           # the name of a program (or PowerShell's & with a stored name) where a command starts
           r'(?:\A|[\n;&|{]|\(\s)' + _INDENT + r'@?(?:\.\s{1,5})?' + _PROGRAM + _NO_LIST + r'|'
           r'(?:\A|[\n;&|{=(])' + _INDENT + r'(?:[&.]|start\s|ii\s)\s{0,5}["\'(]?\$[\w:{]|'
           # & (Join-Path $env:TEMP "a.exe"), (& .\a.exe), $x = .\a.exe
           r'(?:\A|[\n;&|{=(])' + _INDENT + r'[&.]\s{0,5}[(@](?:(?![&|{=(]' + _INDENT + r'[&.]\s{0,5}[(@])[^\n;]){0,200}?\.(?:exe|scr|msi|bat|cmd)\b|\(\s{0,5}&\s{0,5}' + _PROGRAM + '|'
           r'\$[\w:]{1,40}\s{0,5}=\s{0,5}(?=\.[\\/])' + _PROG_NAME + r'|(?:\A|[\n;&|])' + _INDENT + r'\(\s{0,5}' + _PROGRAM + _NO_ITEM + '|'
           r'\b(?:start|call|do|else|explorer(?:\.exe)?|sudo|wine)\s{1,10}@?'
           r'(?:(?:/d\s{0,3}' + _WORD + r'|/affinity\s{1,3}\w{1,16}|/\w{1,12}|"[^"\n]{0,80}")\s{1,10}){0,6}'
           + _PROGRAM + _NO_ITEM + r'|'
           # if exist a.exe a.exe, if defined x a.exe, if "%x%"=="1" (a.exe
           r'(?:\b(?:exist|defined|errorlevel|equ|neq|geq|leq|gtr|lss)\s{1,5}|==\s{0,5})' + _WORD + r'\s{1,10}\(?\s{0,5}'
           + _PROGRAM + _NO_ITEM + r'|'
           r'\b(?:powershell|pwsh)["\']?\s{1,5}(?:-\w{1,20}\s{1,5}(?:(?:hidden|minimized|bypass|unrestricted|remotesigned)\s{1,5})?){0,8}'
           r'["\'{&\s]{0,4}' + _PROGRAM + '|'
           r'\s/[ckr]\s{0,5}["\']{0,3}' + _PROGRAM)
Near.slow.add(_STARTS)
# PowerShell accepts any unambiguous start of a parameter name (-e, -ec, -enc, -enco ...), "/" or a typographic dash in
# place of "-", and quotes around the value.
_DASH = '[-/\u2013\u2014\u2015]'
_ENC_ARG = _DASH + '(?:' + '|'.join(sorted({'encodedcommand'[:i] for i in range(1, 15)} | {'ec'}, key=len, reverse=True)) + ')'
_WIN_ARG = _DASH + '(?:' + '|'.join(sorted(('windowstyle'[:i] for i in range(1, 12)), key=len, reverse=True)) + ')'
# "/d 1" of reg.exe and "-Value 1" of PowerShell, also as 0x1
_DATA_1 = r'[-/](?:d|v(?:a(?:l(?:ue?)?)?)?)[\s:]{1,10}["\']?(?:0x0{0,7})?1\b'
# The class of the restore snapshots and what follows it, as long as that does not pick one snapshot by its ID (left open:
# what one character may be, and how many)
_SNAPSHOTS = r'win32_shadowcopy\b(?:(?!win32_shadowcopy|(?<!\$)\b(?:id|deviceobject)["\']?\s{0,5}(?:-eq\b|=))'
_ALL = (1 << 40, 'any')                         # anywhere in the text


def _both(rare, other):
    """Both patterns somewhere in the text, in either order."""
    return Near(rare, _ALL, other), Near(other, _ALL, rare, first=1)


# The two words in a sentence ("check your login data") are no browser file. A part of a path is, and so is the whole name
# in quotes or in a list without spaces, when the text also has what a reader of that file needs: the folder or the
# database it is in, or the key. The label "Login data" of a sign-in form has none of these.
_LOGIN_FILE = (r'\\login data\b|(?:(?<!/)|(?<=[\w}%*]/))/login data(?: for account)?(?:["\'`\\*]|-journal)')
_LOGIN_NAME = r'(?<!/)/login data(?: for account)?\s{0,5}(?:\n|\r|\Z)|["\'`|,;*]login data(?: for account)?(?:["\'`|;*\\/]|,(?!\s)|-journal|\.\w)'
_LOGIN_PLACE = (r'[\\/]user data\b|user data[\\/]|[\\/"\'`]local state["\'`\\/]|web data\b|localappdata|applicationdata|'
                r'[\\/"\'`%@_]appdata|env[.:]{1,2}appdata|application support|\.config[\\/]|sqlite|os_crypt|encrypted_key|'
                r'unprotectdata|protecteddata|[%:]userprofile|\$home\b|expanduser|path\.home\b')
# Windows' decrypt call is also how a program keeps its own settings private. It counts next to the name of a browser or
# another program whose logins are kept that way.
_DPAPI = r'cryptunprotectdata|win32crypt'
_DPAPI_OF = (r'chrom(?:e|ium)\b|\bbrave\b|\bopera\b|\bvivaldi\b|\byandex\b|\bmsedge\b|[\\/]edge\b|firefox|mozilla|discord|'
             r'user data\b|local state\b|login data\b|web data\b|[\\/"\']cookies\b|os_crypt|encrypted_key|wallet|metamask|exodus')
_DECODES = r'\batob\(|base64\.b64decode|buffer\.from\([^)]{0,200}base64'
_STORED = (r'\b(?P<name>[a-z_$][\w$]{0,40})\s*=\s*(?:window\.|self\.|globalthis\.)?(?:atob\(|base64\.b64decode\(|buffer\.from\()'
           r'[\s\S]{0,300}?')
# ".exec(" is what every pattern in JavaScript has (/a(.*)b/.exec(text)). It runs something only as a method of these.
_EXEC_OWNER = r'child_process|\bbuiltins\b|__builtins__|wscript\.shell|activexobject|\bshelljs\b'
_PY_RUNS = r'(?:exec|eval)(?:(?<![\w.]exec)(?<![\w.]eval)|(?<=builtins\.....)|(?<=__builtins__\.....))\s*\('
_BY_TOOL = 'abuses built-in Windows tools to run code'
# The lure: press Win+R, paste, press Enter. "Press Win+R, type winver" and lists of shortcuts are ordinary help, so the
# paste step has to be there as something to do (or the words of a fake "are you human" check).
_WIN_R = r'win(?<![a-z0-9]win)(?:dows)?(?:\s{1,5}logo)?\s{0,5}(?:key|button)?\s{0,5}\+\s{0,5}r\b'
_WIN_X = _WIN_R[:-3] + r'x\b'
_CTRL_V = r'(?:ctrl|control)\s{0,5}\+\s{0,5}v\b'
_PRESS_V = r'press\s{1,5}(?:the\s{1,5})?(?:keys?\s{1,5})?' + _CTRL_V
_ENTER = r'(?<!\+)(?<!\+\s)\benter\b'
_HUMAN = r'captcha|\brobot\b|\bhuman\b(?!-|\s{1,5}(?:resource|interface|readable|error))'
_PASTE = (_PRESS_V + r'|\b(?:hold|hit|push|use|do|then|and)\s{1,5}' + _CTRL_V + '|' + _CTRL_V + r'(?!(?:<[^<>]{0,60}>|[-\s:=|]){0,12}pastes?\b)[\s\S]{0,60}?(?:\bok\b|' + _ENTER + ')|'         # ("Ctrl + V  Paste" is a list of keys)
          r'\bpast(?:e|ing)\s{1,5}(?:in|into|it|the|this|that|and|your|our|with|using|by)\b|\b(?:select|choose|click)\W{1,5}paste\b')
_RUN_BOX = _WIN_R + '|' + _WIN_X + r'|\brun\s{1,5}(?:command\s{1,5})?(?:box|dialog|window|prompt)\b'
_TERMINAL = r'\bterminal\b|powershell|\bcommand\s{1,5}prompt\b'
_COPY_OLD = r'execcommand\s{0,5}\(\s{0,5}["\'`]copy'
_COMMAND_TEXT = (r'(?:(?<!class=)["\'`]|<textarea[^<>]{0,200}>)\s{0,20}(?:(?:powershell|pwsh|mshta)(?:\.exe)?\s{1,5}[^\s"\'`]|'
                 r'cmd(?:\.exe)?\s{0,5}/[ck])')      # a command in the page's own code
_COPY_NEW = r'navigator\.clipboard\.writetext'
# The same, also further on in a quoted text ("conhost powershell -c ..."), a download handed on to be run, or the text of
# an element that hides what it does. The bare word curl next to a copy button is on countless pages for developers.
_COPIED = (_COMMAND_TEXT + r'|["\'`][^"\'`<>\n]{0,200}?(?:\b(?:powershell|pwsh)(?:\.exe)?\s{1,5}[-/&{]|\bmshta(?:\.exe)?\s{1,5}[^\s"\'`]|'
           r'\bcmd(?:\.exe)?\s{0,5}/[ck]|\b(?:curl|iwr|irm)\b[^"\'`<>\n]{0,300}?\|\s{0,5}(?:iex|cmd|powershell|pwsh)\b|'
           r'\biex\b[^"\'`<>\n]{0,100}?\b(?:curl|iwr|irm)\b)|["\'`]\s{0,20}(?:iwr|irm)\s{1,5}[^\s"\'`]|'
           r'>\s{0,20}(?:mshta(?:\.exe)?\s[^<>\n]{0,10}?https?:|(?:powershell|pwsh)(?:\.exe)?\s[^<>\n]{0,200}?'
           r'(?:\bhidden\b|\biex\b|\birm\b|\biwr\b|\s' + _ENC_ARG + r'\s))')
_PRESS_KEYS = (
    Near(_WIN_R, (400, 'any'), _PASTE + '|' + _HUMAN),
    Near(_PRESS_V, (400, 'any'), _HUMAN + '|' + _RUN_BOX), Near(_HUMAN + '|' + _RUN_BOX, (400, 'any'), _PRESS_V, first=1),
    Near(_TERMINAL, (400, 'any'), _PRESS_V, (200, 'any'), _ENTER, first=1),
    Near(_PRESS_V, (400, 'any'), _TERMINAL, (200, 'any'), _ENTER))
# These four have an ordinary use that looks the same: build a project, act on old files, remove a service, set up a
# data source. In a script file they get the few points of TOOLS_EVERYDAY, and the 15 of the rule below only with a sign
# of the trick. As a running command, a start-up entry, in a shortcut or in a macro they count in full (COMMAND_RULES).
_TOOL_LINES = (
    Near(r'installutil', L, r'/u'),
    Near(r'forfiles', L, r'/c'),
    Near(r'odbcconf', L, r'/a'),
    Near(r'msbuild', L, r'\.(xml|csproj)'))
TOOLS_EVERYDAY = (4, 'uses a Windows tool that can also run other code (msbuild, forfiles, InstallUtil or odbcconf)', _TOOL_LINES)
# a file in a folder for temporary or shared files, written without a space
_LOOSE = (r'(?:%(?:temp|tmp|appdata|localappdata|public)%|\$\{?env:(?:temp|tmp|appdata|localappdata|public)\b|\\te?mp\\|'
          r'\\programdata\\|%programdata%|\\appdata\\|\\users\\public\\)[^\s"\'|&;<>]{0,200}')
# A batch file that is a PowerShell script as well hands its own file to PowerShell: iex (get-content "%~f0" -raw). Nothing is built
# there: that text is this file, and every rule has read it. Only the whole file as it is. A part of it, one that is changed
# first, or another file counts.
_NOT_ITSELF = (r'(?!\s{0,5}(?:get-content|gc|cat|type)\s{1,5}(?:-(?:raw|path|literalpath)\s{1,5}){0,3}(?:\\?["\'])?'
               r'(?:%~[a-z]{1,6}0|\$pscommandpath|\$myinvocation\.mycommand\.(?:path|definition))(?:\\?["\'])?(?:\s{1,5}-raw)?'
               r'\s{0,5}\)\s{0,5}(?:[#"\';\n]|\Z))')
# Each rule is (points, reason, pattern); a pattern is a regex, or a tuple of regexes and Near chains (any one hits).
Near.slow.add(_WIN_ARG + r'\s+1\b')              # (one letter behind a dash or slash: anywhere in a large script)
SCRIPT_RULES = [
    (25, 'downloads something from the internet and runs it', (
        # the download is run straight from memory: iex (...download...)  /  download ... | iex
        Near(r'\biex\b|invoke-expression', L, _DL),
        Near(_DL, L, r'\|\s{0,20}(iex|invoke-expression)\b'),
        Near(_DL, (300, 'any'), r'\biex\b|invoke-expression'),        # kept in a variable, run a line or two later
        # (Python, node and the like run what comes in only when they are given nothing else to run. "curl ... | python -c ..." and
        # "| python -m json.tool" read the answer of a web service: every coding assistant does that all day)
        Near(_CURL + '|' + _WGET, L, r'https?:', L, r'\|\s{0,20}(?:sudo\s{1,5})?(?:(?:iex|sh|bash|cmd|powershell|pwsh)\b|(?:python[\d.]{0,5}|py|node|perl|ruby|php)(?:\.exe)?'
             r'(?:\s{1,5}-(?:x\s?utf8|[a-z]|\d(?:\.\d{1,2})?)(?<!-[cmepr])(?=[\s"\'`;&|)]|$)){0,5}\s{0,5}(?:-(?=[\s"\'`;&|)]|$)|(?=["\'`;&|)\n]|$)))'),
        # what is downloaded is a program or script, and something is run afterwards
        Near(_DL_ANY, L, _PROG_EXT, A, _STARTS),
        Near(_DL_ANY, A, _PROG_URL, A, _STARTS),
        Near(_PROG_URL, A, _DL_ANY, A, _STARTS),
        # Windows tools that have no everyday reason to download in a script
        Near(r'bitsadmin[^\n]{0,30}/transfer|certutil[^\n]{0,40}-urlcache|msxml2\.(server)?xmlhttp|'
             r'winhttp\.winhttprequest', A, _RUNS),
        # Python that runs what it fetched
        # (model.eval(), session.exec(...) and app.exec() of everyday libraries run no text)
        Near(_PY_RUNS, L, r'urlopen\(|requests\.get\(|urllib\.request'),
        Near(r'urlopen\(|requests\.get\(', (300, 'any'), _PY_RUNS),
        r'\b(?:exec|eval)\s*\([^)\n]{0,80}?(?:urlopen\(|requests\.get\()',
        Near(r'\bbuiltins\b|__builtins__', _ALL, r'urlopen\(|requests\.get\(', (300, 'any'), r'\b(?:exec|eval)\s*\('))),
    (15, 'runs hidden or encoded commands', (
        _ENC_ARG + r'\s+["\']?[a-z0-9+/=]{40,}|' + _WIN_ARG + r'\s+["\']?h(i(d(d(e(n)?)?)?)?)?\b|(?<![a-z])frombase64string|'
        r'\[convert\]::frombase64',
        Near(r'powershell|pwsh', L, _WIN_ARG + r'\s+1\b'),         # -WindowStyle 1 is Hidden
        # decoding is everyday code in JavaScript and Python; it counts only when the decoded text is run
        # (nor is one that stands inside the text which is run, as in the modules of a webpack bundle: that text is looked at itself)
        Near(r'eval(?<!\weval)\s*\((?!"(?:[^"\\\n]|\\.){80})|exec(?<![\w.]exec)\s*\(|new\s+function\s*\(', (80, 'line'), _DECODES),
        _both(_EXEC_OWNER, r'\.exec\s*\([^)\n]{0,80}?(?:' + _DECODES + ')'),
        # ...or stored in a name first and that name is then run. A decode and an unrelated "new Function" close
        # together (any minified library) is not that.
        _STORED + r'(?:eval(?<!\weval)|exec(?<![\w.]exec)|new\s+function)\s*\(\s*(?P=name)\b',
        _both(_EXEC_OWNER, _STORED + r'\.exec\s*\(\s*(?P=name)\b'))),
    (25, 'tries to switch off or blind antivirus', (
        r'amsiutils|amsiinitfailed|amsiscanbuffer|disablerealtimemonitoring(?:\s+|\s*:\s*)(\$true|1)|'
        # (set to 0 it switches Defender on again)
        r'disableantispyware(?!(?:(?!\b1\b)[^\n&|;]){0,60}?(?:\s0\b|\b0x0+\b|dword:0{8}|\$false))',
        # the same as a policy value in the registry, set to 1 (the value may stand before or after its name)
        r'disablerealtimemonitoring\b[^\n&|;]{0,80}?' + _DATA_1,
        _DATA_1 + r'[^\n&|;]{0,80}?\bdisablerealtimemonitoring\b',
        Near(r'add-mppreference|set-mppreference', L, r'-exclusion'),
        Near(r'set-mppreference', L, r'-disable\w{0,40}(?:\s{1,10}|\s{0,10}:\s{0,10})(\$true|1)\b'))),
    (12, 'sets up automatic start (scheduled task, Run key, service or Startup folder)',
     r'(schtasks(\.exe)?\s+/create|register-scheduledtask|new-scheduledtaskaction|currentversion[\\/]{1,2}run|'
     r'start menu[\\/]{1,2}programs[\\/]{1,2}startup|new-service\s|sc(\.exe)?\s+create\s)'),
    (35, 'deletes backups or restore points (ransomware behaviour)', (
        r'vssadmin(\.exe)?\s+delete\s+shadows|shadowcopy\s+delete',
        # the snapshots fetched as objects and deleted on the same line. Not the one snapshot picked by its ID: that is
        # how a backup script clears up its own. (.delete() with empty brackets: .delete(x) is everyday JavaScript)
        _SNAPSHOTS + r'[^\n]){0,300}?(?:\.delete(?:\s{0,5}\(\s{0,5}\)|_\b)|\bremove-(?:ciminstance|wmiobject)\b|\brcim\b|\brwmi\b|'
        r'(?:%|\bforeach(?:-object)?)\s{1,10}["\']?delete\b)',
        # the same over several lines: the loop's own first step, and VBScript's .Delete_ (only WMI has that name)
        _SNAPSHOTS + r'[^\n]){0,300}?\|\s{0,20}(?:%|foreach(?:-object)?)\s{0,20}\{\s{0,80}(?:\$_|\$psitem)\.delete\s{0,5}\(',
        _SNAPSHOTS + r'[\s\S]){0,500}?\.delete_\b',
        r'\bremove-ciminstance\b[^\n&|;]{0,120}?\bwin32_shadowcopy\b',
        Near(r'bcdedit', L, r'recoveryenabled\s+no'),
        Near(r'wbadmin', L, r'delete\s+catalog'))),
    (15, _BY_TOOL, (
        r'mshta(\.exe)?\s+["\']?(https?:|vbscript:|javascript:)',
        Near(r'regsvr32', L, r'/i:\s{0,10}https?'),
        Near(r'rundll32', L, r'javascript:|https?:|appdata'),
        Near(r'msiexec', L, r'/q', L, r'https?:'),
        Near(r'cmstp', L, r'/s'),
        Near(r'installutil[^\n]{0,300}?/u', L, _LOOSE + r'\.(exe|dll)\b|https?:'),
        Near(r'installutil', L, _LOOSE + r'\.(exe|dll)\b|/logtoconsole=false', L, r'/u'),
        # forfiles that starts something else than cmd's own del, move or echo, or that names one program of Windows
        Near(r'forfiles', L, r'/c', L, r'powershell|pwsh|mshta|[wc]script|rundll32|regsvr32|msiexec|https?:|'
             + _LOOSE + r'\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta)\b'),
        Near(r'forfiles', L, r'/m\s{1,10}["\']?\w{1,60}\.exe\b', L, r'/c'),
        Near(r'odbcconf', L, r'/a', L, r'\bregsvr\b'),
        Near(r'msbuild', L, _LOOSE + r'\.(xml|csproj)\b'),
        Near(r'wmic', L, r'process\s+call\s+create'))),
    (20, 'reads browser passwords, cookies or crypto wallets',
     (_LOGIN_FILE + r'|cookies\.sqlite|logins\.json|key4\.db|wallet\.dat|[\\/]local state\b|["\']local state\b(?!\s{1,5}[a-z])|browser_cookie3',
      _both(_LOGIN_NAME, _LOGIN_PLACE), _both(_DPAPI, _DPAPI_OF))),
    (15, 'sends data to a Telegram bot or Discord webhook', r'(api\.telegram\.org/bot|discord(app)?\.com/api/webhooks)'),
    (12, 'goes after Discord, Steam or Telegram sessions',
     r'(discord[^\n]{0,40}(local storage|leveldb)|\\steam\\config\\loginusers|(?<![a-z0-9_])tdata[\\/]|(?<![a-z0-9+])ssfn\d{1,30}(?![a-z0-9+/]))'),
    (12, 'weakens Windows security settings', (
        r'enablelua[^\n]{0,20}\b0\b|consentpromptbehavioradmin|set-executionpolicy\s+(bypass|unrestricted)(?![^\n#;|&]{0,80}-scope\s+process)',
        Near(r'netsh\s+(adv)?firewall\s+set', L, r'off|disable'),
        Near(r'set-netfirewallprofile', L, r'-enabled\s+(false|\$false)'),
        Near(r'reg(\.exe)?\s+add', L, r'image file execution|winlogon'))),
    # (what a program calls its own function, "def eval(", is no use of it)
    (10, 'builds and runs code on the fly',
     r'((?<!\bdef )(?<!\bstatic )(?<!\bfunction )\beval\s*\((?!\s*\))|\bexec\s*\(\s*(compile|base64|zlib|marshal|__import__)|marshal\.loads|(?:invoke-expression|\biex)\s*\(' + _NOT_ITSELF + '|'
     r'\[scriptblock\]::create|activexobject\(["\']wscript\.shell|createobject\(["\']wscript\.shell["\']\)\.run)'),
    (8, 'contacts a bare IP address or anonymous file/paste host', (
        # (not this PC itself, and for the Tor network a whole address: ".onion" alone is in every list of endings)
        r'https?://(?!127\.|0\.0\.0\.0)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|pastebin\.com/raw|paste\.ee/r|transfer\.sh|gofile\.io|'
        r'[a-z2-7]{16}\.onion\b|https?://[^\s"\'<>]{1,80}\.onion\b|'
        r'ngrok(-free)?\.(io|app)|trycloudflare\.com',
        Near(r'raw\.githubusercontent\.com', (300, 'url'), r'\.(exe|ps1|bat|dll)'))),
    (35, 'ClickFix trick: tells you to paste a command into Win+R or a terminal', _PRESS_KEYS + (
        Near(_COPY_NEW, (1500, 'any'), _COPIED), Near(_COPIED, (1500, 'any'), _COPY_NEW, first=1),
        Near(_COPY_OLD, (1500, 'any'), _COMMAND_TEXT), Near(_COMMAND_TEXT, (1500, 'any'), _COPY_OLD))),
    (15, 'adds a user or opens remote access', (
        r'net\s+user\s+\S{1,64}\s+\S{1,128}\s+/add|net\s+localgroup\s+administrators\s+\S{1,64}\s+/add|'
        r'fdenytsconnections[^\n]{0,20}\b0\b|enable-psremoting|screenconnect|ngrok\s+tcp',
        Near(r'anydesk', L, r'--install'))),
    # Assembly.Load given bytes (decoded, downloaded or held in a variable) runs a program that never exists as a
    # file. Loading a named library - Load("System.Windows.Forms, ..."), LoadWithPartialName, Add-Type - is not that.
    (15, 'loads a program straight into memory, so there is no file to check',
     r'assembly\]::load\s*\(\s*(\$|\(|\[(system\.)?convert\]|\[byte|\[(system\.)?io\.file\])'),
    (15, 'clears Windows event logs (hides what was done)',
     (r'(wevtutil(\.exe)?\s+(cl|clear-log)\s|clear-eventlog\s|remove-eventlog\s)',
      # (many programs have a clearLog() of their own, for a box on the screen)
      _both(r'\.clear(?:event)?log\s*\(', r'nteventlogfile|diagnostics\.event|eventing\.reader|eventlogsession'))),
]
CLICKFIX_RULE = SCRIPT_RULES[12][2]


def _fetched(ext, runs):
    get = (_DL_ANY + r'|bitsadmin[^\n]{0,30}/transfer|certutil[^\n]{0,40}-urlcache|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest')
    ext = r'\.(?:' + ext + r')\b'
    url = r'https?://[^\s"\'<>]{1,300}' + ext
    return Near(get, L, ext, A, runs), Near(get, A, url, A, runs), Near(url, A, get, A, runs)


# The first rule for a script that is downloaded: it is started in other ways than a program (_STARTS). Not asked of web
# pages and JavaScript: a page that explains an installation has the same lines.
_WSH_NAME = _PROG_NAME.replace('exe|scr|msi|bat|cmd', 'vbs|vbe|jse|wsf|hta')
# Addresses under which only the maker itself can put a program. (Not github.com and the like: anyone can.)
_MAKERS_OWN = re.compile(r'(?:https://)?(?:dl\.google\.com/|go\.microsoft\.com/fwlink/|aka\.ms/|download\.microsoft\.com/|'
                         r'download\.visualstudio\.microsoft\.com/|builds\.dotnet\.microsoft\.com/|dot\.net/v1/|'
                         r'msedge\.sf\.dl\.delivery\.mp\.microsoft\.com/|www\.python\.org/ftp/|nodejs\.org/dist/|'
                         r'(?:hf\.co|huggingface\.co)/cli/install\.(?:ps1|sh)(?![\w.-])|get\.scoop\.sh(?![\w.-])|(?:community\.)?chocolatey\.org/install\.ps1(?![\w.-])|sh\.rustup\.rs(?![\w.-])|'
                         r'win\.rustup\.rs/|static\.rust-lang\.org/rustup/|bun\.sh/install(?:\.ps1)?(?![\w.-])|'
                         r'(?:claude\.ai|astral\.sh/uv|deno\.land|get\.pnpm\.io|ollama\.com|pixi\.sh|fly\.io|ohmyposh\.dev)/install\.(?:ps1|sh|cmd)(?![\w.-])|'
                         r'install\.python-poetry\.org/?(?![\w./@:-])|awscli\.amazonaws\.com/awscliv2|repo\.anaconda\.com/(?:miniconda|archive)/|'
                         # (only by the name of a branch or a version: under the number of a change, GitHub shows anybody's copy there too)
                         r'raw\.githubusercontent\.com/(?:pyenv-win/pyenv-win|nvm-sh/nvm)/(?:master|main|head|v\d{1,3}(?:\.\d{1,3}){0,2})/(?!\.))')
# (and no way from there to another folder, or, with an @ behind the name, to another site)
_STAYS_THERE = r'(?![^\s"\'`|;$]{0,200}(?:\.\.|%|@))'
# the words that only make the object the download is called on
_DL_OBJECT = re.compile(r'(?:\(\s{0,5}|\b)new-object\s{1,5}(?:system\.)?net\.webclient\s{0,5}\)?')
_DL_FROM = re.compile(r'\s{0,5}(?:\(\s{0,5}|(?:-(?:usebasicparsing|uri|useb|[fslg]{1,5}|(?:o|-output)\s{1,3}["\']?[\w.\\%-]{1,200}["\']?)\s{1,5}){0,3})["\']{0,2}(\$\w{1,40}\b|[^\s"\'),;|]{4,400})')


# What may stand behind the address: with curl only these options (each other word would be one more address), with PowerShell's commands
# anything but one more address and what sends the download elsewhere or takes any certificate
_DL_REST = re.compile(r'["\']{0,2}((?:[^\n;|&)]|(?<=>)&(?=\d)){0,1500})')
_CURL_REST = re.compile(r'(?:\s{1,20}(?:-(?:o|-output|outfile)\s{0,3}(?:"[^"\n]{1,250}"|\'[^\'\n]{1,250}\'|(?!-)[^\s"\']{1,250})|-[fslgo]{1,6}(?=\s|$)|'
                        r'--(?:fail|silent|show-error|location|remote-name|compressed|progress-bar|create-dirs|ssl-no-revoke|ssl-revoke-best-effort|tlsv1\.[23])(?=\s|$)|'
                        r'--(?:retry|retry-delay|connect-timeout|max-time)\s{1,3}\d{1,4}|-(?:usebasicparsing|useb)(?=\s|$)|\d?>{1,2}\s{0,2}(?:&\d|nul\b|/dev/null|\$null)))*["\'\s]*')
_ELSEWHERE = re.compile(r'://|\\\\|\s-{1,2}(?:proxy|skip|resolve|config|insecure|k\b|x\b|certificate|session|allow)')
_CLIMBS = re.compile(r'\.\.|\\|%(?!20)|[{}@]|(?<!^https)://')

# & $env:TEMP\setup.exe: the program lies in the folder for temporary files under a plain name
_RUNS_SAVED = re.compile(r'&\s{0,5}"?\$env:te?mp\\[\w.-]{1,100}\.(?:exe|msi|ps1)\b"?')


def makers_own_download(t):
    """Does this script (lower case) fetch nothing but what lies at a maker's own address? Every download has to name such an
    address right behind it, or a variable that is set once, to one. Anything put together, decoded or run otherwise
    is a no."""
    t = _DL_OBJECT.sub(' ', re.sub(r'[`^\\]\n', ' ', t.replace('\r', '')))
    t = _RUNS_SAVED.sub('& saved', t) if '&' in t else t
    for name in set(re.findall(r'&\s{0,5}(\$\w{1,40})\b', t)):          # $s = "...\install.ps1"; iwr ... -OutFile $s; & $s
        if len(re.findall(re.escape(name) + r'\s{0,5}[+*/%-]?=', t)) == 1 and re.search(r'-outfile\s{1,3}["\']?' + re.escape(name) + r'\b', t) and \
                re.search(re.escape(name) + r'\s{0,5}=\s{0,5}(?:\(?join-path\s{1,3}(?:-path\s)?["\']?\$env:te?mp["\']?\s{1,3}(?:-childpath\s)?)?(["\']?)(?:\$env:te?mp\\)?[\w.\\:-]{1,200}\.(?:ps1|exe|msi)\1(?=[\s;)]|$)', t):
            t = re.sub(r'&\s{0,5}' + re.escape(name) + r'\b', '& saved', t)
    if re.search(r'frombase64|\[char|-join|-replace|\.replace\(|-f\s|certutil|bitsadmin|xmlhttp|http://|invoke-expression\s{1,5}\$|\biex\s{1,5}\$|'
                 r'set-variable|new-variable|-enc|&\s{0,5}\$|urllib|requests\.|'
                 # (the address says nothing when certificates are not checked, when somebody else's computer passes the download on, or
                 # when the command is one that the script made itself)
                 r'validationcallback|webproxy|https?_proxy|all_proxy|drivers\\etc|(?:set|new)-alias|\bdoskey\b|'
                 r'\bfunction\s{1,5}(?:global:)?(?:iwr|irm|curl|wget|invoke-)', t):
        return False
    found = list(re.finditer(_DL_ANY, t))
    for m in found:
        x = _DL_FROM.match(t, m.end())
        if not x:
            return False
        at = x[1]
        if at.startswith('$'):
            sets = re.findall(re.escape(at) + r'\s{0,5}([+*/%-]?=)\s{0,5}([^\n]{0,500})', t)
            value = re.fullmatch(r'(["\'])([^"\'$`]{8,400})\1\s{0,5};?\s{0,5}(?:#.*)?', sets[0][1]) if len(sets) == 1 and sets[0][0] == '=' else None
            if not value:
                return False
            at = value[2]
        rest = _DL_REST.match(t, x.end())[1]
        if not _MAKERS_OWN.match(at) or '$' in at or '`' in at or _CLIMBS.search(at):
            return False
        if not _CURL_REST.fullmatch(rest) if m[0].startswith(('curl', 'wget')) else _ELSEWHERE.search(rest):
            return False
    return bool(found)


SCRIPT_FETCHED = (
    _fetched('ps1', (
        r'\b(?:powershell|pwsh)(?:\.exe)?["\']?\s{1,5}(?:[-/]\w{1,20}\s{1,5}(?:\w[\w.]{0,15}\s{1,5})?){0,8}["\'{&\s]{0,4}'
        r'(?!https?:)[^\s"\'|&;<>]{1,250}\.ps1\b|'
        # .\a.ps1, & "a.ps1", . C:\x\a.ps1, & (Join-Path $x a.ps1)
        r'(?:(?:\A|[\n;&|{(]|\$[\w:]{1,40}\s{0,5}=)' + _INDENT + r'(?:&\s{0,5}|\.\s{1,5}|(?=\.\.?[\\/]))|(?:\A|[\n;&|{])' + _INDENT + r'(?=[a-z]:[\\/]))'
        r'(?:"[^"\n]{1,250}\.ps1"|\'[^\'\n]{1,250}\.ps1\'|[^\s"\'|&;<>=?,(){}]{1,250}\.ps1\b|\(\s{0,5}join-path\s[^\n;]{1,200}?\.ps1\b)'
        + _NO_ITEM)),
    _fetched('vbs|vbe|jse?|wsf|hta', (
        r'\b(?:wscript|cscript|mshta)(?:\.exe)?["\']?\s[^\n&|;]{0,250}?\.(?:vbs|vbe|jse?|wsf|hta)\b|'
        r'(?:(?:\A|[\n;&|{]|\(\s)' + _INDENT + r'@?|\s/[ckr]\s{0,5}["\']{0,3}|\b(?:start|call|do|else|explorer(?:\.exe)?)\s{1,10}@?'
        r'(?:(?:/d\s{0,3}' + _WORD + r'|/\w{1,12}|"[^"\n]{0,80}")\s{1,10}){0,6})' + _WSH_NAME + _NO_LIST)))
# For the command line of a running program or a start-up entry only, on top of SCRIPT_RULES (analyze_command). A script
# or a manual may well mention these; a command line that has them is doing it. A reason that SCRIPT_RULES has too is
# counted once.
_C = (40000, 'any')                             # longer than any command line Windows can start
_CERT_DL = _DASH + r'(urlcache|verifyctl)\b'
# an address to download from: not Windows' own list of trusted roots, and not the "delete" that empties the cache (as
# the last word: a file to save to can be called delete.txt)
_CERT_URL = r'\b(?:https?|ftp)://(?!ctldl\.windowsupdate\.com/)[^\s"\']++["\']?+(?!\s+["\']?delete["\']?\s*(?:$|[&|<>)"\']))'
_TASK, _TASK_SET = r'\bschtasks\b', r'[-/](create|change)\b'
_WEB_ADDR = r'(?:https?|ftp)://'
_SHARE = r'\\\\(?!\.\\)[\w.-]{1,255}(?:@\w{1,5}){0,2}\\'                   # \\server\ - also \\server@80\, \\server@ssl@443\
_DAV = r'\\\\[\w.-]{1,255}(?:(?:@(?:ssl|\d{1,5})){1,2}|\\davwwwroot)\\'   # a "share" that is really a web server
_MSI_FROM = r'(?<=[\s"\'])[-/](?:i|package|a|p|update|j[mu]?)["\']?\s*["\']?(?:' + _WEB_ADDR + '|' + _DAV + ')'
_MSI_QUIET = r'(?<=[\s"\'])[-/](?:q(?:uiet|[nbrf])?|passive)\b'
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
    (15, _BY_TOOL, _TOOL_LINES),
    # Only where the address says what to run. A printer share named later on a rundll32 line, a web address handed to a
    # local installer as a setting, a logon script on the office server and "net use" of a web folder are everyday.
    (25, 'has a Windows tool run code straight from a web address or a network share', (
        r'\bmshta(?:\.exe)?["\']?\s+["\']?(?:' + _WEB_ADDR + '|' + _SHARE + ')',
        r'\b(?:rundll32|regsvr32)(?:\.exe)?["\']?\s+(?:[-/][\w:]{1,20}\s+){0,6}["\']?' + _SHARE,
        Near(r'\bregsvr32\b', _C, r'[-/]i:["\']?(?:' + _WEB_ADDR + '|' + _SHARE + ')'),
        Near(r'\bmsiexec\b', _C, _MSI_FROM, _C, _MSI_QUIET), Near(r'\bmsiexec\b', _C, _MSI_QUIET, _C, _MSI_FROM),
        _DAV + r'[^"\n|&<>]{0,300}?\.(?:exe|dll|cpl|scr|msi|ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|py|jar)\b')),
]

_SCATTERED = {why for pts, why, _ in SCRIPT_RULES if pts < 25} | {DOWNLOAD_AND_STARTS[1], TOOLS_EVERYDAY[1]}      # (see rate_parts)
_B64_GAPS = re.compile(r'[^a-z0-9+/]+')
_NO_B64 = re.compile(r'[^a-z0-9+/]')


def longest_b64_run(t):
    """Length of the longest run of base64 letters in (lower-case) text, in one pass. A regex such as
    [a-z0-9+/]{1500,} retries from every letter of every shorter run, which takes minutes on a crafted file."""
    return max(map(len, _B64_GAPS.split(t)), default=0)


def has_run(t, n, other):
    """Whether n letters stand in a row in t none of which `other` matches (a compiled pattern for one letter). Every such row has one
    of each n-th letter of the text in it, so only the rows around those are measured, and most of a text is never looked at."""
    for i in range(n - 1, len(t), n):
        if not other.match(t, i):
            m = other.search(t, i)
            end = m.start() if m else len(t)
            if end >= n and (end - i >= n or not other.search(t, end - n, i)):
                return True
    return False


def obfuscation_checks(r, t, prefix=''):
    hits = []
    # (speed only, here and below: a pattern is counted only when the signs it cannot do without are there often enough)
    chars, adds = '[char' in t, t.count('+')
    if chars and len(re.findall(r'\[char\]\s*\d+', t)) >= 15:
        hits.append('character-code strings')
    if 'chr' in t and len(re.findall(r'chrw?\(\s*\d+\s*\)', t)) >= 20:
        hits.append('chr() strings')
    if ':~' in t and len(re.findall(r'%[a-z_0-9]+:~-?\d+,\d+%', t)) >= 15:
        hits.append('batch substring tricks')
    # p^o^w^e^r^s^h^e^l^l: cmd.exe drops the carets, a search for the word does not find it. Three letters in a row
    # each split by a caret is not how anyone writes a line continuation or escapes an ampersand.
    if (prefix or ext_of(r.get('name') or r.get('path') or '') in ('bat', 'cmd')) and len(re.findall(r'[a-z]\^[a-z]\^[a-z]', t)) >= 3:
        hits.append('caret-split commands')
    if t.count('`') >= 20 and len(re.findall(r'\w`[a-z_]', t.replace('`r`n', ' '))) >= 20 and \
            ext_of(r.get('name') or r.get('path') or '') not in ('js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'html', 'htm', 'vue', 'ahk'):
        # (backticks are ordinary string quotes in JavaScript, and `n is a line break in AutoHotkey; `r`n is one in PowerShell,
        # Nullable`1 the name of a type in .NET)
        hits.append('PowerShell backtick tricks')
    if has_run(t, 1500, _NO_B64):
        hits.append('large hidden base64 block')
    joins = [m.start() for m in re.finditer(r'["\']\s*\+\s*["\']', t)] if adds >= 60 else []
    if any(b - a <= 60_000 for a, b in zip(joins, joins[59:])):         # (close together: a large library has as many here and there)
        hits.append('strings chopped into pieces')
    elif adds + t.count('&') >= 12 and len(re.findall(r'["\'][a-z0-9.]{1,4}["\']\s*[+&]\s*(?=["\'][a-z0-9.]{1,4}["\'])', t)) >= 12:
        hits.append('words chopped into pieces of a few letters')
    if '-f' in t and '}' in t and re.search(r'["\'](?:\{\d\}){2,}["\']\s*-f\s', t) and re.search(r'[&.]\s*\(\s*["\'(]', t):
        hits.append('command name assembled with the format operator')
    if any(x in t for x in _ALIAS_OF) and _IEX_ALIAS.search(t):
        hits.append('command name picked out of a system variable')
    if chars and len(re.findall(r'\[char\]\s*(?:\(\s*)?(?:0x[0-9a-f]+|\d+)', t)) + 3 * t.count('[char[]]') >= 15 \
            and 'character-code strings' not in hits:
        hits.append('character-code strings')
    codes = t.count('fromcharcode(')
    # (a large library has a dozen of them for its own work with text; written-out codes are what a disguise is made of)
    if codes >= 8 and (len(t) < 15000 * codes or len(re.findall(r'fromcharcode\(\s*(?:0x[0-9a-f]+|\d+)', t)) >= 8) or \
            codes and re.search(r'fromcharcode\((?:\s*\d+\s*,){30}', t):
        hits.append('character-code strings (JavaScript)')
    if hits:
        add(r, 12 + 4 * (len(hits) - 1), prefix + 'heavily disguised code (' + ', '.join(hits) + ')')


_CONCAT = re.compile(r"""'\s*\+\s*'|"\s*[+&]\s*\"""")
_FORMAT = re.compile(r"""["']((?:\{\d\})+)["']\s*-f\s*((?:["'][^"'\n]{0,200}["']\s*,\s*){0,9}["'][^"'\n]{0,200}["'])""")
_IEX_ALIAS = re.compile(r"""\$env:comspec\[\s*4\s*,\s*(?:15|24|26)\s*,\s*25\s*\]\s*-join\s*(?:''|"")|"""
                        r"""\$pshome\[\s*(?:4|21)\s*\]\s*\+\s*\$pshome\[\s*(?:30|34)\s*\]\s*\+\s*["']x["']|"""
                        r"""\$shellid\[\s*1\s*\]\s*\+\s*\$shellid\[\s*13\s*\]\s*\+\s*["']x["']|"""
                        r"""\$verbosepreference\.tostring\(\)\[\s*1\s*,\s*3\s*\]\s*\+\s*["']x["']\s*-join\s*(?:''|"")""")
_ALIAS_OF = '$env:comspec', '$pshome', '$shellid', '$verbosepreference'          # (speed only: every match of _IEX_ALIAS has one of these)


def _chr(n):
    try:
        c = chr(int(n, 0) if n.startswith('0x') else int(n))
    except (ValueError, OverflowError):
        return ' '
    return c.lower() if ' ' <= c <= '~' and c not in '"\'' else ' '


_SET_PROGRAM = re.compile(r'\bset\s{1,5}"?([\w.-]{1,40})=\s{0,3}"?([^"\n&|<>=]{1,250}\.(?:exe|scr|msi|bat|cmd|ps1|vbs|vbe|jse?|wsf|hta))"?'
                          r'(?=\s{0,5}(?:[&|)\n]|\Z))')
_CMD_NAME = re.compile(r'("?)([%!])([\w.-]{1,40})\2("?)')
_FETCH_LINE = re.compile(r'https?:|bitsadmin|certutil|' + _DL_ANY)


def fill_in_programs(t):
    """A batch file's text (lower case) with %f% and !f! written out where "set f=" gave f the path of a program or script
    and a line that downloads something names it: that is the file which the rules want to see started."""
    paths = dict(_SET_PROGRAM.findall(t)) if 'set' in t and '=' in t else {}
    if paths:
        lines = re.sub(r'\^\r?\n', ' ', t).split('\n')
        named = {m.group(3) for x in lines if '%' in x or '!' in x if _FETCH_LINE.search(x) for m in _CMD_NAME.finditer(x)}
        paths = {k: v for k, v in paths.items() if k in named}
    if not paths:
        return t

    def put(m):
        path = paths.get(m.group(3))
        if path is None:
            return m.group(0)
        if ' ' in path and not m.group(1) and not m.group(4) and t[m.start() - 1:m.start()] in ('', ' ', '\n', '@', '(', '&', '|'):
            return '"' + path + '"'
        return m.group(1) + path + m.group(4)
    return _CMD_NAME.sub(put, t)


_STR = r"""(?:'([^'\n]{0,400})'|"([^"\n]{0,400})")"""
_SWAPPED = re.compile(_STR + r"""\s{0,3}\)?\s{0,3}(?:\.replace\(\s{0,3}(?:\[string\]\s?)?""" + _STR + r"""\s{0,3},\s{0,3}(?:\[string\]\s?)?""" + _STR + r"""\s{0,3}\)|-[ci]?replace\s{0,3}\(?\s{0,3}""" + _STR
                      + r"""(?:\s{0,3},\s{0,3}""" + _STR + r""")?)""")
_VB_SWAPPED = re.compile(r'\breplace\(\s{0,3}"([^"\n]{0,400})"\s{0,3},\s{0,3}"([^"\n]{1,40})"\s{0,3},\s{0,3}"([^"\n]{0,40})"\s{0,3}\)')
_BACKWARDS = re.compile(_STR + r"""\s{0,3}\)?\s{0,3}\[\s{0,3}-\s?1\s{0,3}\.\.\s{0,3}-\s?\d{1,4}\s{0,3}\](?:\s{0,3}\)?\s{0,3}-join\s{0,3}(?:''|""))?""")
_VB_BACKWARDS = re.compile(r'\bstrreverse\(\s{0,3}"([^"\n]{0,400})"\s{0,3}\)')
_CALLED = re.compile(r"""([&.])\s{0,3}(?:\(\s{0,3}(?:-join\s{0,3})?){0,3}(?:'([a-z][\w.-]{1,60})'|"([a-z][\w.-]{1,60})")(?:\s{0,3}\)?\s{0,3}-join\s{0,3}(?:''|""))?(?:\s{0,3}\)){0,3}(?=[\s;|)}]|\Z)""")
_CHOICE = re.compile(r'\[([^\\\]^-]{1,20})\]')


def _swap(m):
    """What 'sch#tasks'.Replace('#', '') says, or 'sch#tasks' -replace '#'. The second takes a pattern: only plain ones are followed."""
    g = [x if x is not None else y for x, y in zip(m.groups()[::2], m.groups()[1::2])]
    s, a, b = (g[0], g[1], g[2]) if g[1] is not None else (g[0], g[3], g[4] or '')
    if not s or not a or b is None:
        return m[0]
    many = _CHOICE.fullmatch(a) if g[1] is None else None
    if g[1] is None and not many:
        a = re.sub(r'\\([^\w\s])', r'\1', a) if not re.search(r'(?<!\\)[.*+?()\[\]{}|^$]|\\\w', a) else ''
        if not a:
            return m[0]
    for x in many[1] if many else [a]:
        s = s.replace(x, b)
    return "'" + s + "'" if len(s) < 2000 and "'" not in s else m[0]


def _put_right(t):
    """Words that a script swaps letters in, writes backwards, or calls by a name in brackets, as they are when it runs."""
    if 'replace' in t:
        for _ in range(4):                                              # .Replace('#', '').Replace('@', 'a')
            was, t = t, _SWAPPED.sub(_swap, t)
            if t == was:
                break
        t = _VB_SWAPPED.sub(lambda m: '"' + m[1].replace(m[2], m[3])[:2000] + '"', t)
    if '..' in t and '[' in t:
        t = _BACKWARDS.sub(lambda m: "'" + (m[1] or m[2] or '')[::-1] + "'", t)
    if 'strreverse(' in t:
        t = _VB_BACKWARDS.sub(lambda m: '"' + m[1][::-1] + '"', t)
    return t


def unbuild_strings(t, js=False):
    """A copy of a script's text with the usual ways of assembling a word at run time undone, so that the rules can
    read 'MS'+'XM'+'L2', Chr(112) & Chr(111), [char]105+[char]101, ("{1}{0}" -f 'ex','i') and the like as the words
    they become. Nothing is run: only these fixed, harmless rewrites are applied. `t` is lower case."""
    if not js:
        t = fill_in_programs(t).replace('`', '')
    t = t.replace('^', '')
    # character codes -> quoted characters, which the joining step below then glues together
    # (the bracket and the spaces after it are one optional group: \s*\(?\s* tries every way to split a run of spaces)
    # (speed only, here and below: each pattern is asked only when the plain text that it cannot do without is there)
    if '[char' in t:
        t = re.sub(r'\[char\[\]\]\s*(?:\(\s*)?((?:(?:0x[0-9a-f]{1,4}|\d{1,5})\s*,\s*){1,2000}(?:0x[0-9a-f]{1,4}|\d{1,5}))\s*\)?',
                   lambda m: "'" + ''.join(_chr(x.strip()) for x in m.group(1).split(',')) + "'", t)
    if 'string.fromcharcode(' in t:
        t = re.sub(r'string\.fromcharcode\(\s*((?:(?:0x[0-9a-f]{1,4}|\d{1,5})\s*,\s*){0,2000}(?:0x[0-9a-f]{1,4}|\d{1,5}))\s*\)',
                   lambda m: "'" + ''.join(_chr(x.strip()) for x in m.group(1).split(',')) + "'", t)
    if '[char' in t:
        t = re.sub(r'\[char\]\s*(?:\(\s*)?(0x[0-9a-f]{1,4}|\d{1,5})\)?', lambda m: "'" + _chr(m.group(1)) + "'", t)
    if 'chr' in t:
        t = re.sub(r'\bchr[w$]?\s*\(\s*(&h[0-9a-f]{1,4}|\d{1,5})\s*\)',
                   lambda m: '"' + _chr(m.group(1).replace('&h', '0x')) + '"', t)
    if any(x in t for x in _ALIAS_OF):
        t = _IEX_ALIAS.sub(' iex ', t)

    def fmt(m):
        args = re.findall(r"""["']([^"'\n]{0,200})["']""", m.group(2))
        try:
            return "'" + ''.join(args[int(i)] for i in re.findall(r'\{(\d)\}', m.group(1))) + "'"
        except IndexError:
            return m.group(0)
    if '-f' in t and '{' in t:
        t = _FORMAT.sub(fmt, t)
    if '+' in t or '&' in t:
        t, n = _CONCAT.subn('', t)
        if n:
            t = _CONCAT.sub('', t)               # 'a'+''+'b' leaves one more join after the first pass
    if not js:
        t = _put_right(t)
        if '+' in t or '&' in t:
            t = _CONCAT.sub('', t)
        t = _CALLED.sub(lambda m: m[1] + ' ' + (m[2] or m[3]), t)          # & ('reg') add -> & reg add
    return t.replace('""', '')


_PUT_TOGETHER = re.compile(r"""'\s*\+\s*'|"\s*[+&]\s*"|fromcharcode\(|\[char|\bchr[w$]?\s*\(|["']\s*-f\s|\$env:comspec|\$pshome|\$shellid|\$verbosepref|"""
                           r"""\^(?<=[a-z]{2}\^)[a-z]{2}|""(?<=\w"")\w""")


def unbuild_parts(t):
    """unbuild_strings for a long JavaScript text: only the parts of it (4,000 letters on both sides) where a word is put together,
    a twentieth of the text on average. Everywhere else the copy reads like the text itself."""
    parts = []
    for m in _PUT_TOGETHER.finditer(t):
        a, b = max(m.start() - 4000, 0), m.end() + 4000
        if parts and a <= parts[-1][1]:
            parts[-1][1] = b
        else:
            parts.append([a, b])
    return ('\n' + ' ' * 700 + '\n').join(unbuild_strings(t[a:b], True) for a, b in parts)


# A dozen bare words in a row, in the middle of which nothing can be run: the list of names an editor colours, or a sentence
_BARE_WORDS = re.compile(r'(?<![\w-])[a-z][\w-]{0,30}(?: [a-z][\w-]{0,30}){11,}+')
_RUN_NAME = re.compile(r'(?<= )(?:iex|invoke-expression)(?= )')


def without_name_lists(t):
    """The text (lower case) with the command that runs a text taken out of such lists."""
    return _BARE_WORDS.sub(lambda m: _RUN_NAME.sub('name', m[0]), t) if ' iex ' in t or ' invoke-expression ' in t else t


# Asking a program on this very PC ("is the server up?") fetches nothing from the internet. It still counts when the answer is
# saved or run, because a program can pass on there what it got from elsewhere.
_HERE = r'https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?=[/?"\'\s)]|$)'
_ASKS_HERE = re.compile(r'\b(?:invoke-webrequest|invoke-restmethod|iwr|irm|curl(?:\.exe)?|wget(?:\.exe)?)(?=\s[^\n;|&{}]{0,300}?' + _HERE + r')'
                        r'(?![^\n;|&{}]{0,600}?(?:\s-outf|\s--output|\s--remote-name|\s-[fgiklnrsv#\d]{0,6}o\s{0,3}(?!\s|/dev/null|nul\b|\$null)|>|https?://(?!localhost|127\.0\.0\.1|\[::1\])))')
_RUNS_ANSWER = re.compile(r'\biex\b|invoke-expression|scriptblock|\|\s{0,20}(?:sudo\s{1,5})?(?:cmd|powershell|pwsh|sh|bash|python[\d.]{0,5}|py|node|perl|ruby|php)\b')


def without_own_pc(t):
    """The script (lower case) without the names of the commands that only ask a program on this PC something."""
    if ('://localhost' in t or '://127.0.0.1' in t or '://[::1]' in t) and not _RUNS_ANSWER.search(t.translate({94: None, 96: None})):
        return _ASKS_HERE.sub('asks-here', t)
    return t


def analyze_script_text(r, t, prefix='', ctx=None, rules=None, single=False):
    """rules: only these of the SCRIPT_RULES (rate_parts has seen that the others are not in the text). single: only what is
    enough on its own (coderules.SINGLE), for a caller that would not look at anything else."""
    if single:
        import coderules as C
        rules = [x for x in SCRIPT_RULES if x[1] in C.SINGLE]
    hits, t = set(), without_own_pc(without_name_lists(t))
    if len(t) < 256 * KB:                       # takes no time worth saving
        ctx = None
    # cmd.exe drops carets and PowerShell drops backticks before running a line (po^wer^shell, i`ex), and "" inside a
    # quoted string is nothing. The rules are run on the text as written and on a copy without them.
    js = ext_of(r.get('name') or r.get('path') or '') in ('js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'html', 'htm', 'vue')
    plain = t.replace('^', '').replace('""', '')
    if not js:
        plain = plain.replace('`', '')          # (backticks are ordinary string quotes in JavaScript)
    long = js and len(t) > 256 * KB             # (speed only: two copies of a large program that hardly differ from it)
    built = unbuild_parts(t) if long else unbuild_strings(t, js)
    texts = [t] + [x for x in dict.fromkeys((built,) if long else (plain, built)) if x != t]
    seen = [{} for _ in texts]                  # per text: which chain patterns are in it at all (speed only)
    for text_in, memo in zip(texts, seen):
        for pts, text, rx in SCRIPT_RULES if rules is None else rules:
            if out_of_time(ctx):
                incomplete(r, 'not all of the script code in this file was checked (time limit)')
                return
            if text not in hits and rule_hit(rx, text_in, memo):
                hits.add(text)
                add(r, pts, prefix + text)
    if single:
        return
    if not js and SCRIPT_RULES[0][1] not in hits and any(rule_hit(SCRIPT_FETCHED, x, m) for x, m in zip(texts, seen)):
        hits.add(SCRIPT_RULES[0][1])
        add(r, SCRIPT_RULES[0][0], prefix + SCRIPT_RULES[0][1])
    if SCRIPT_RULES[0][1] not in hits and any(rule_hit(DOWNLOAD_AND_STARTS[2], x, m) for x, m in zip(texts, seen)):
        add(r, DOWNLOAD_AND_STARTS[0], prefix + DOWNLOAD_AND_STARTS[1])
    if prefix + _BY_TOOL not in {x[1] for x in r['reasons']} and any(rule_hit(_TOOL_LINES, x, m) for x, m in zip(texts, seen)):
        if prefix:                              # nobody has a shortcut or a macro for these
            add(r, 15, prefix + _BY_TOOL)
        else:
            add(r, *TOOLS_EVERYDAY[:2])
    if ps_hidden_encoded(built):
        add(r, 20, prefix + HIDDEN_ENCODED)
    obfuscation_checks(r, t, prefix)
    # Disguise is not harmful by itself (minified and packed code is everywhere), and neither is a download or
    # starting a program. Words that only appear once the disguise is undone, and that download or run something,
    # are the combination a dropper has and ordinary code does not.
    if built != plain and any(x[1].startswith(prefix + 'heavily disguised code') for x in r['reasons']):
        prim = r'(?:' + _DL_ANY + r'|\biex\b|invoke-expression|wscript\.shell|shell\.application|msxml2\.|' \
               r'winhttp\.|adodb\.stream|scripting\.filesystemobject|powershell|cmd(?:\.exe)?\s*/c|\.run\b|shellexecute)'
        prim = re.compile(prim)
        now, was = ({m.group(0) for a, b, last in spots(prim, x, {}) or [(0, len(x), len(x))] for m in prim.finditer(x, a, b) if m.start() <= last}
                    if x else set() for x in (built, built and plain))
        if now - was:
            add(r, 22, prefix + 'the disguise hides commands that download or start something ('
                + ', '.join(sorted(x.strip() for x in now - was)[:3]) + ')')
    for s in IOCS['strings'] | IOCS['domains']:
        if s in t:
            add(r, 45, prefix + f'contains text found in malware samples ({s})', True)


_QUOTED_EXE = re.compile(r'"(?:[^"\n]*\\)?([\w.-]+)\.exe"')


_INNER_QUOTES = re.compile(r'(?<=[\w./:\\-])"+(?=[\w./:\\-])')
_SLASHED_PATH = re.compile(r'(?:\b[a-z]:|%\w+%)[\\/][^\s"\'<>|]*')


def analyze_command(r, cmd, deep=0):
    """Rates the command line of a running program or a start-up entry. A tool started with its whole path in quotes
    ("C:\\Windows\\System32\\mshta.exe" ...) is rated like its plain name, which is how the rules are written. The
    same for what Windows reads the same way: quotes in the middle of a word, and C:/folder/file. What an encoded PowerShell
    command says is rated with the same rules, also when it holds another one."""
    t = str(cmd or '').lower()
    plain = _QUOTED_EXE.sub(r'\1.exe', t)
    same = _SLASHED_PATH.sub(lambda m: m.group(0).replace('/', '\\'), _INNER_QUOTES.sub('', plain))
    for x in dict.fromkeys((t, plain, same)):                           # (a reason found in several counts once: add)
        for pts, why, rx in COMMAND_RULES:                              # first: a tool that counts in full here does not
            if rule_hit(rx, x):                                         # get the points of its everyday use as well
                add(r, pts, why)
        analyze_script_text(r, x)
    texts = encoded_texts(cmd, not deep) if deep < 3 else []
    if any(len(x) >= 15 for x in texts):                                # also when quotes or blanks hid it from the rules above
        add(r, *SCRIPT_RULES[1][:2])
        if _HIDDEN_WORDS.search(re.sub('["\']', '', same)):
            add(r, 20, HIDDEN_ENCODED)
    if any(len(x) >= 563 for x in texts):                               # 1,500 letters of base64
        add(r, 12, ENCODED_BLOCK)
    if texts:
        analyze_command(r, '\n'.join(said(cmd, not deep)[0]), deep + 1)


ENCODED_BLOCK = 'heavily disguised code (large hidden base64 block)'
HIDDEN_ENCODED = 'starts PowerShell hidden with an encoded command'
# What these say is how a command was handed over, not what it does
FORM_ONLY = {SCRIPT_RULES[1][1], ENCODED_BLOCK, HIDDEN_ENCODED}
_SAID_MAX = 128 * KB                                                    # rated of what one line says, in each layer
_LINE_WORDS = re.compile(r'(?:\\\\|\\"|[^ \t"]|"(?:\\\\|\\"|[^"])*+"?+)++')         # the words of a program's own line, as Windows splits it
_TEXT_WORDS = re.compile(r'(?:[^\s"\',;|&<>(){}]++|"[^"]*+"?+)++')      # the words of a text, as cmd and PowerShell split it
_ENC_WORD = re.compile(_DASH + '?' + _ENC_ARG, re.I)                    # (a second dash is dropped by PowerShell)
_VALUE = re.compile(r'(?:[\s\'"\\^]*+[A-Za-z0-9+/=])*+')
_HIDDEN_WORDS = re.compile(_WIN_ARG + r'\s++(?:h[a-z]{0,20}|1)\b')
_QUOTE = '["\'\u2018-\u201f]'                                            # PowerShell takes the typographic ones as well
# A value in quotes in a script, whatever quotes stand before it; and one that is only put together when the script runs
_ENC_QUOTED = re.compile(r'(?<!\w)' + _ENC_ARG + _QUOTE + r'?[\s,]++' + _QUOTE + r'([A-Za-z0-9+/=\s]++)', re.I)
_ENC_COMPUTED = re.compile(r'(?:powershell|pwsh)[^\n|;]{0,200}?\s' + _ENC_ARG + r'''["']?\s++["']?[$(]''', re.I)


def _encoded_values(cmd, line=True, deep=0):
    """{what it says: the word that says it} for each -EncodedCommand (base64 of UTF-16) in a program's own command line
    (line) or in the text of a script, read as PowerShell reads it: blanks and quotes in the value do not count, and
    neither does a damaged letter. Nothing is run."""
    import base64
    out, s = {}, str(cmd or '')[:_SAID_MAX]
    plain = s.replace('^', '').replace('`', '')                         # cmd and PowerShell drop these
    for raw in ([_LINE_WORDS.findall(s)] if line else []) + [_TEXT_WORDS.findall(plain)] + [
            ['-enc', m[1]] for m in _ENC_QUOTED.finditer(plain)]:
        words = [w.replace('\\"', '').replace('"', '') for w in raw]
        for i, w in enumerate(words):
            if _ENC_WORD.fullmatch(w.strip(' \t\r\n\'').replace('^', '')) and i + 1 < len(words):
                v = re.match(r'[A-Za-z0-9+/]*+={0,2}', re.sub(r'[\s\'\\^]+', '', words[i + 1])).group()
                v = v[:-1] if len(v) % 4 == 1 else v
                try:
                    b = base64.b64decode(v + '=' * (-len(v) % 4), validate=True)
                except ValueError:
                    continue
                if len(b) >= 16:                                        # (less is a word after another tool's /e)
                    out.setdefault(b.decode('utf-16-le', 'replace'), _VALUE.match(raw[i + 1]).group())
            elif deep < 2 and len(w) > 12 and re.search(r'\s', w):      # cmd /c "powershell -enc ..."
                for t, x in _encoded_values(w, False, deep + 1).items():
                    out.setdefault(t, x)
    # the ways of splitting can find one value whole and cut short: in this order the whole one comes right after
    bare = {t: t.rstrip('\ufffd') for t in out}
    row = sorted(out, key=lambda t: (bare[t], len(t)))
    short = {t for t, u in zip(row, row[1:]) if bare[t] and len(u) > len(t) and u.startswith(bare[t])}
    return {t: x for t, x in out.items() if t not in short}


def encoded_texts(cmd, line=True):
    """What stands behind each -EncodedCommand of a command line, or of the text of a script (line=False)."""
    return list(_encoded_values(cmd, line))


def hidden_commands(cmd, line=True):
    """encoded_texts, and what is encoded once more inside of these."""
    out, todo = {}, [(x, 1) for x in encoded_texts(cmd, line)]
    while todo and len(out) < 50:
        x, deep = todo.pop(0)
        if x not in out:
            out[x] = None
            todo += [(y, deep + 1) for y in encoded_texts(x, False)] if deep < 4 else []
    return list(out)


def said(cmd, line=True):
    """(what the encoded commands say, those in Ellis's own wrapper unpacked, and whether that is all of it)."""
    out, room, whole = [], _SAID_MAX, True
    for t in encoded_texts(cmd, line):
        if room <= 0:
            return out, False
        x = V.unpacked(t)
        if not x and ('frombase64string' in t.lower() and re.search('(?:gzip|deflate)stream', t, re.I) or _ENC_COMPUTED.search(t)):
            whole = False                                               # packed, and not by Ellis
        x = x or t
        out.append(x[:room])
        whole, room = whole and len(x) <= room, room - len(x)
    return out, whole


def beside(cmd, line=True):
    """The rest of a command line: all but the encoded values."""
    s = str(cmd or '')
    for x in _encoded_values(cmd, line).values():
        s = s.replace(x, ' ')
    return s


_NUMBERS = re.compile(r'(?:(?:0x[0-9a-f]{1,2}|\d{1,3})\s*+,\s*+)++')
_DECODED = re.compile(r'''frombase64string\([\s(]*+['"][a-z0-9+/]{16}|=\s*+['"][a-z0-9+/]{32,}+={0,2}['"]''')


def _holds_data(t):
    """True for a text with data in it that Ellis did not read: a large block, also cut in pieces or written as numbers, or any
    base64 that the text itself decodes."""
    t = unbuild_strings(t.lower())
    if 'frombase64string' in t and (longest_b64_run(t) >= 100 or _DECODED.search(t)):
        return True
    return (sum(n for n in map(len, _B64_GAPS.split(t)) if n >= 200) >= 1500
            or sum(n for n in map(len, _NUMBERS.findall(t)) if n >= 40) >= 1500)


def read_in_full(cmd, deep=0):
    """True for an encoded PowerShell command that Ellis could read from the first letter to the last, in every layer, with
    no large block of data in it or beside it."""
    texts, whole = said(cmd, not deep)
    return bool(texts) and whole and deep < 3 and not _holds_data(beside(cmd, not deep)) and all(
        t.strip() and '\ufffd' not in t and all(c.isprintable() or c in '\r\n\t' for c in t)
        and (read_in_full(t, deep + 1) if encoded_texts(t, False) else not _holds_data(t)) for t in texts)


def only_form(r):
    """True when a command would not be reported for what it does, only for being encoded or hidden."""
    return sum(x[0] for x in r['reasons'] if x[0] > 0 and x[1] not in FORM_ONLY) < 20


def plain_task_command(r, cmd):
    """True for a schtasks command whose only signs are that it sets up a task and that the task's window is hidden, as
    in an ordinary backup task. The start-up check reports the new task itself, with what it starts."""
    return ({x[1] for x in r['reasons'] if x[0] > 0} <= {SCRIPT_RULES[1][1], SCRIPT_RULES[3][1]}
            and not re.search(_ENC_ARG + r'\s|frombase64', str(cmd or '').lower()))


_AHK_WINDOW = re.compile(r'\bahk_exe\s++[^\s"\'`,)]{1,200}+')
_WEB_OBJECT = re.compile(r'winhttp\.winhttprequest|msxml2\.(?:server)?xmlhttp')
_LISTS_PROFILES = re.compile(r'\blast_?used\b|\blast_active_profiles\b|\binfo_cache\b')
_LOGIN_DATA = re.compile(r'login data|web data|[\\/"\'`]cookies\b|logins\.json|key4\.db|wallet')
_STATE_KEY = re.compile(r'os_crypt|encrypted_key|unprotect|dpapi')
_HOTKEY_TEXT = re.compile(r'win(?:dows)?\s{0,5}(?:key)?\s{0,5}\+\s{0,5}r|press\s{1,5}ctrl\s{0,5}\+\s{0,5}v')


_NEEDS_WINDOWS = {'runs hidden or encoded commands', 'adds a user or opens remote access', 'contacts a bare IP address or anonymous file/paste host'}
_OUTSIDE_BROWSER = re.compile(r'activexobject|\bwscript\b|getobject\s{0,5}\(|child_process|\brequire\s{0,5}\(|process\.(?:binding|mainmodule|dlopen)|'
                              r'@cc_on|@if\b|\bdeno\.|\bbun\.')


def browser_extension(path, t):
    """Is this script (t: lower case) a part of an extension installed in a browser, with nothing in it that works outside a browser?"""
    m = re.match(r'([a-z]:\\[^!]*\\extensions\\[a-p]{32}\\\d[\d._]{0,40}\\)', plain(path), re.I)
    return bool(m and re.search(r'\b(?:chrome|browser)\.(?:runtime|tabs|storage)\b', t) and not _OUTSIDE_BROWSER.search(t)
                and os.path.isfile(m[1] + 'manifest.json'))


# Script files that Windows itself runs. (A .js is only one of them when it uses what the Windows script host offers.)
_SHELL_RUNS = {'ps1', 'psm1', 'psd1', 'bat', 'cmd', 'vbs', 'vbe', 'wsf', 'wsc', 'sct', 'hta', 'jse', 'js', 'reg', 'inf'}
_HOST_USED = re.compile(r'(?:activexobject|createobject)\s{0,3}\(\s{0,3}["\'](?:wscript\.shell|shell\.application|adodb\.stream|scripting\.filesystemobject)|'
                        r'\bwscript\.(?:createobject|shell|scriptfullname|sleep|arguments|quit)\b')
_SCRIPT_HOST = re.compile(r'\bactivexobject\b|\bwscript\.|\bgetobject\s{0,3}\(')


def big_program(ext, t):
    """Is this .js (t: lower case) a whole program put into one file, for a browser or Node.js? Among its many words are lists of the
    names of commands, which are no commands. Anything that uses the Windows script host is none, however long it is."""
    return ext in ('js', 'mjs', 'cjs') and len(t) > 256 * KB and not present(_HOST_USED, t)


_BLOCK = re.compile(r'(?<![a-z0-9+/])[a-z0-9+/]{4096,}+')            # (only from its first letter on: see longest_b64_run)
_PART, _LAP = 96 * KB, 32 * KB
_LOCAL_STATE = re.compile(r'\blocal state\b')
# (a program that writes a line of PowerShell and puts a text of its own into it this way, as VS Code does for its terminal)
_OWN_TEXT = re.compile(r"frombase64" r"string(?=\(\\?'\$\{)")


def _scattered(why):
    """Is this a sign that means little by itself? A large program has the words for several of them, megabytes apart."""
    return why in _SCATTERED or why.startswith(('heavily disguised code (', 'the disguise hides commands that '))


def rate_parts(r, t, ctx=None):
    """Rates the text (lower case) of a whole program in one file (big_program). The signs that mean little by themselves count
    together only where they stand close together, as they do in the harmful part that somebody has put into such a program:
    32 KB apart at most, or up to 96. The text is halved as long as both of them can still be in it."""
    t = _BLOCK.sub(lambda m: m[0][:2048], t)            # (what such a block holds is looked at in carried_files and hidden_code)
    t = _OWN_TEXT.sub('decode', t)
    best = []

    def points(rs):
        return sum(x[0] for x in rs)

    def part(a, b, rules):
        nonlocal best
        own = new_result('')
        own['name'] = r['name']
        analyze_script_text(own, t[a:b], ctx=ctx, rules=rules)
        if own['incomplete']:
            incomplete(r, 'not all of the script code in this file was checked (time limit)')
        weak = []
        for x in own['reasons']:
            if _scattered(x[1]):
                weak.append(x)
            elif not own['incomplete'] or not x[1].startswith('not all of '):
                add(r, *x)
        if points(weak) <= points(best):
            return
        if len(weak) < 2 or points(weak) < 20 or b - a <= _PART or out_of_time(ctx):
            best = weak
            return
        found, mid = {x[1] for x in own['reasons']}, (a + b) // 2
        for lo, hi in (a, mid + _LAP // 2), (mid - _LAP // 2, b):
            part(lo, hi, [x for x in SCRIPT_RULES if x[1] in found])

    for i in range(0, max(len(t) - _LAP, 1), 4 * MB - _LAP):
        part(i, min(i + 4 * MB, len(t)), None)
    for x in best:
        add(r, *x)


def strong_signs(r, text, ctx=None):
    """Adds what the rules for running code (coderules.py) say about a script that has not been started yet. They know whole
    techniques, such as switching off Defender or a remote shell, and are strict enough for code that is about to run."""
    import coderules as C                                       # (it imports this module)
    for part in C.pieces(text):
        if out_of_time(ctx):
            incomplete(r, 'not all of the script code in this file was checked (time limit)')
            break
        for pts, why in C.signs(part):
            add(r, pts, why)
    C.once(r)


def encoded_commands(r, data, ctx=None):
    """Rates what a script hands to PowerShell in encoded form: that is code as well, and hides from every rule for text."""
    for hidden in encoded_texts(get_text(data, 4 * MB, True), False)[:20]:
        if out_of_time(ctx):
            break
        analyze_command(r, hidden, 1)
        for x in [hidden] + hidden_commands(hidden, False):
            strong_signs(r, x, ctx)


def rate_code(r, text, ext='', ctx=None):
    """Rates code that was found inside a file, handed to Windows or hidden, with the rules for running code. Of the general rules
    only those count that need no second sign. A download from a maker's own site is no reason; what comes with it still is."""
    import coderules as C
    own, low = new_result(''), text.lower()
    strong_signs(own, low, ctx)
    general = new_result('')
    analyze_script_text(general, low, ctx=ctx, single=True)
    own['reasons'] += [x for x in general['reasons'] if x[1] in C.SINGLE]
    if ext in ('py', 'pyw', 'js', 'mjs', 'cjs'):
        import fetchrun
        import listeners
        import orders
        own['reasons'] += [(pts, why, False) for pts, why in C.table_signs(low, C.JS_RULES if ext.endswith('js') else C.PY_RULES)]
        own['reasons'] += [(pts, why, False) for pts, why in fetchrun.signs(ext, text, line=len(text) < 32768) + listeners.signs(ext, text) + orders.signs(ext, text) if pts >= 45]
    elif ext in ('php', 'rb', 'pl', 'r', 'jl'):
        import fetchrun
        import srcfetch
        own['reasons'] += [(pts, why, False) for pts, why in fetchrun.signs(ext, text) + srcfetch.signs(ext, text) if pts >= 45]
    else:
        import shellthief
        own['reasons'] += [(pts, why, False) for pts, why in shellthief.signs(ext if ext in shellthief.KINDS else 'ps1', text) if pts >= 45]
    makers = any(x[1] in C.DOWNLOADS for x in own['reasons']) and makers_own_download(low)
    for pts, why, _ in own['reasons']:
        if not (makers and why in C.DOWNLOADS):
            add(r, pts, why)
    if own.get('incomplete'):
        incomplete(r, 'not all of the script code in this file was checked (time limit)')


# The programs of Windows that fetch or run something, by name; and what is fetched given straight to a shell
_TOOL_NAMES = re.compile(r'(?<![\w.$-])(?:mshta|msiexec|rundll32|regsvr32|certutil|bitsadmin|powershell|pwsh|curl|wscript|cscript|iex|invoke-expression)\b')
_HOSTS = re.compile(r'https?://([\w.-]{4,250})')
_TO_A_SHELL = r'\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)(?:\.exe)?\s[^\n|]{0,500}?%s[^\n|]{0,500}\|\s{0,5}(?:cmd|powershell|pwsh|iex|invoke-expression)\b'
_FETCHED_RUN, _FETCHED_OPENLY = re.compile(_TO_A_SHELL % 'https?://'), re.compile(_TO_A_SHELL % r'(?:http://(?!localhost|127\.)|https?://(?!127\.)(?:\d{1,3}\.){3}\d)')


def handed_signs(r, command, hidden=False):
    """The rules for running commands that also count for one that a script hands to Windows. hidden: the script hid it, tool and all."""
    import coderules as C
    low = command.lower()
    for pts, why, rx in (COMMAND_RULES[0], COMMAND_RULES[1], COMMAND_RULES[-1]):
        if rule_hit(rx, low):
            add(r, pts, why)
    if (_FETCHED_RUN if hidden else _FETCHED_OPENLY).search(low) and not any(x[1] in C.DOWNLOADS for x in r['reasons']):     # (not said yet)
        add(r, *SCRIPT_RULES[0][:2])


_APART = re.compile(r'\.shellexecute(?:\s{0,3}\(|\s)\s{0,3}(?:"((?:[^"\n]|""){2,300})"|\'([^\'\n]{2,300})\')\s{0,3},\s{0,3}(?:"((?:[^"\n]|""){2,8000})"|\'([^\'\n]{2,8000})\')', re.I)


def hidden_code(r, text, ext, ctx=None):
    """Undoes the disguises of a script (undisguise.py: only by working on its text, nothing is run) and rates what comes out.
    Returns the texts that were hidden."""
    import coderules as C
    import undisguise as U
    own, ways, low = new_result(''), {}, text.lower()
    for m in itertools.islice(_APART.finditer(text), 200) if 'shellexecute' in low else ():         # the program and its options, each in a text of its own
        x = ((m[1] or m[2]) + ' ' + (m[3] or m[4])).replace('""', '"')
        rate_code(r, x, ctx=ctx)
        handed_signs(r, x)
    found = U.layers(text, ext, ctx and ctx['deadline'])
    for how, x in found:
        if out_of_time(ctx):
            incomplete(r, 'not all of the script code in this file was checked (time limit)')
            break
        n = len(own['reasons'])
        rate_code(own, x, ext, ctx)
        if len(x) < 4000 and any(y not in low for y in _TOOL_NAMES.findall(x.lower()) + _HOSTS.findall(x.lower())):     # (the tool or the site was hidden)
            handed_signs(own, x, True)
        for y in C.handed('a.' + ext, x):
            rate_code(own, y, '', ctx)
        if len(own['reasons']) > n:
            ways[how] = None
    for pts, why, _ in own['reasons']:
        add(r, pts, why)
    if own['reasons']:                          # what does harm and hides it was not written by an administrator
        serious = any(pts >= 25 and why not in C.EVERYDAY for pts, why, _ in own['reasons'])
        add(r, 20 if serious else 10, 'hides what it does (' + '; '.join(list(ways)[:2]) + ')')
    C.once(r)
    return [x for _, x in found]


CARRIES = 'carries a program in its own text'
CARRIES_HIDDEN = 'carries a program in its own text and hides it'
IS_TEXT_OF = 'is a program written as text'
IS_SCRIPT = 'is a script like harmful ones, under a harmless name'
NO_CERTIFICATE = 'says it is a certificate or a key, but holds something else'
STARTS_CARRIED = 'starts the program it carries'
_STARTS_IT = re.compile(
    r'start-process|invoke-item|invoke-expression|\b(?:saps|iex|ii)\b|\.start\(|\.shellexecute|\.run\b|\.exec\b|\bshell\(|\brun(?:wait)?\b[ ,(]|createprocess|'
    r'startfile|subprocess|popen|os\.system|child_process|execfile|spawn|rundll32|regsvr32|msiexec|::load\(|\.load\(|entrypoint|loadlibrary|dllcall|'
    r'virtualalloc|virtualprotect|createthread|&\s{0,3}["$(]|^[ \t@]*(?:start\b|call\s|["%a-z][^\r\n>|]{0,200}\.(?:exe|com|scr)\b)', re.M)


def _is_text(head):
    return b'\0' not in head or head[:2] in _UTF16_MARKS or bool(_unmarked_wide(head))


def script_as_text(r, data, name, ctx, depth):
    """A harmful script that is saved as notes.txt or photo.jpg, for another program to run. It is rated like a script; what counts
    here is only whether that would be reported as harmful, because a text does nothing by itself."""
    import codetext
    ext = ext_of(name)
    if ext not in codetext.ENDINGS or not 20 <= len(data) <= MB or not _is_text(bytes(data[:4 * KB])):
        return
    kind, long = codetext.script_in(get_text(data, MB, True))
    if not kind or depth > MAX_NEST:
        return
    sub = new_result(r['path'] + '.' + kind, len(data))
    analyze_blob(sub, 'text.' + kind, data, ctx, depth + 1)
    finalize(sub)
    if sub['score'] >= (45 if long else 70):
        why = max(sub['reasons'], key=lambda x: x[0])[1]
        add(r, 50 if ext in LOOKS_HARMLESS - {'txt', 'csv'} else 40, f'{IS_SCRIPT} ({codetext.NAMES[kind]}): {why}')


def written_as_text(r, data, name, ctx, depth):
    """A program can be saved as plain text, or as what looks like a certificate, which nothing starts and hardly anything reads.
    One command of Windows makes the program of it again."""
    import carried
    head = bytes(data[:4 * KB])
    if len(head) < 400 or not _is_text(head):
        return
    text = get_text(data, carried.TEXT, True)
    parts = carried.like_data(text)
    if parts:
        carried_files(r, data, name, parts, ctx, depth, plain=True)
        if carried.framed(text):
            add(r, 20, NO_CERTIFICATE)


def carried_files(r, data, name, texts, ctx, depth, plain=False):
    """Checks the files that a script carries in its own text (carried.py takes them out, nothing is run) like files in an archive.
    plain: texts are the parts of a file that is no script."""
    import carried
    import coderules as C
    texts = (texts or []) if plain else [get_text(data, 24 * MB, True)] + (texts or [])
    found = carried.files(texts, ctx['deadline'])
    for x in texts[:20] if not plain else ():
        if not ctx_expired(ctx):
            found += [f for f in carried.encrypted(x, name.rsplit('.', 1)[-1].lower()) if f[2] not in [y[2] for y in found]]
    members, how = [], ''
    for way, kind, b in found if depth < MAX_NEST else ():
        if ctx_expired(ctx):
            incomplete(r, f'not all of the files that this {"text" if plain else "script"} carries were checked (time or size limit)')
            break
        ctx['budget'] -= len(b)
        kind = {'ole': 'msi'}.get(kind, kind)
        sub = new_result(f'{r["path"]}!carried file {len(members) + 1}.{kind}', len(b))
        listed_hash(sub, b)
        analyze_blob(sub, f'carried file {len(members) + 1}.{kind}', b, ctx, depth + 1, size=len(b))
        finalize(sub)
        members.append(sub)
        if kind in ('exe', 'lnk'):                      # (documents and archives are carried as templates every day)
            how = max(how, way, key=lambda x: (bool(re.search('scrambled|backwards|swapped|encrypted', x)), len(x)))
    if how:
        hidden = re.search('scrambled|backwards|swapped|encrypted', how)
        if plain:
            add(r, 35 if hidden else 20, f'{IS_TEXT_OF} ({how})')
        else:
            add(r, 35 if hidden else 15, f'{CARRIES_HIDDEN if hidden else CARRIES} ({how})')
        said = C.DOWNLOADS | {SCRIPT_RULES[0][1], SCRIPT_RULES[14][1], DOWNLOAD_AND_STARTS[1]}       # (the same in other words)
        if not plain and not said & {x[1] for x in r['reasons']} and any(_STARTS_IT.search(x.lower()) for x in texts):
            add(r, 15, STARTS_CARRIED)
    if members:
        merge_members(r, members)


def rate_given(r, kind, code, ctx=None):
    """Rates code that a program is given on its command line. kind: the ending a file with it would have. What PowerShell and
    cmd are given has been rated by the rules for commands already, so there only what it hides is left."""
    import coderules as C
    if kind not in ('ps1', 'bat'):
        for x in [code] + C.handed('a.' + kind, code):
            rate_code(r, x, kind if x is code else '', ctx)
            if x is not code:
                handed_signs(r, x[:8000])
    else:
        import shellthief
        for pts, why in shellthief.signs(kind, code):
            if pts >= 45 and why not in [x[1] for x in r['reasons']]:
                add(r, pts, why)
    hidden_code(r, code, kind, ctx)
    if {x[1] for x in r['reasons']} == {C.UNPACKED}:                # nothing but that it was encoded: no reason when all of it could be read
        import undisguise as U
        found = U.layers(code, kind)
        if found and not any(_holds_data(x) for _, x in found):
            r['reasons'].clear()


_RUNS_TEXT = re.compile(rb'\biex\b|invoke-expression', re.I)
_SHELL_WORDS = tuple(x.encode() for x in 'powershell pwsh mshta rundll32 regsvr32 certutil bitsadmin schtasks wmic msiexec vssadmin wbadmin bcdedit netsh'.split())
_SHELL_SHORT = re.compile(rb'(?<![a-z0-9_])(?:cmd|reg|net|sc)(?:\.exe)?["\'`]?[ \t),]')


def _names_a_shell(data):
    """Is one of the shells and tools of Windows named here? In a few milliseconds per MB, for every source file goes through this."""
    low = data.lower()
    return any(x in low for x in _SHELL_WORDS) or _SHELL_SHORT.search(low) is not None


def hands_a_shell(data, name):
    """Whether this is a build file, a hook of Git or program code that names a shell of Windows (few do: a look that costs next to nothing)."""
    import coderules as C
    kind = C.build_kind(name) or name.lower().endswith('config') and not ext_of(name)
    return bool(kind) and (_names_a_shell(bytes(data[:4 * MB])) or kind == 'told' and _RUNS_TEXT.search(data[:4 * MB]) is not None)


_RUNS_SOMETHING = re.compile(r'\beval\b|\bexec|\bspawn|child_process|\bsystem\b|popen|passthru|shell_exec|proc_open|new Function|create_function|\bassert\s?\(|\$\w{1,40}\s?\(\s?["\']|\bqx\b|%x\W', re.I)


_NO_WINDOW = re.compile(r'\s[-/]w(?:in(?:dowstyle)?)?\s{1,5}["\']?(?:h(?:idden)?|1)\b', re.I)
_WHOLE = re.compile(r'(?:[a-z]:|%systemdrive%)[\\/]*(?:users(?:[\\/]+[^\\/<>]{1,60})?)?[\\/]*|%(?:userprofile|homepath)%[\\/]*', re.I)      # a whole drive, or all of a user


def opened_file(r, data, name):
    """Rarer files that fetch or start something when a folder or the file itself is opened: desktop.ini, calendar entries, Windows Sandbox."""
    base, ext = name.replace('\\', '/').rpartition('/')[2].lower(), ext_of(name)
    if base != 'desktop.ini' and ext not in ('ics', 'wsb'):
        return
    if len(data) > 4 * MB:
        if ext != 'ics':                                # (a large calendar is ordinary, and analyze_ics reads it)
            cut_short(r, 'this file is too large, so what it does when opened was not checked')
        return
    text = get_text(data, 4 * MB, True)
    if base == 'desktop.ini':
        # (folders on a company's own server take their picture from there: only a computer outside)
        if any(far_address(x.strip(' \t"@')) for x in re.findall(r'^[ \t]*(?:iconresource|iconfile|localizedresourcename|infotip|logo)[ \t]*=([^\r\n]{1,1000})', text, re.M | re.I)[:20] if not x.strip(' \t"@').lower().startswith('http')):
            share = 'points to a network share - opening the folder can leak your Windows login hash'
            if share not in [x[1] for x in r['reasons']]:
                add(r, 25, share)
    elif ext == 'ics':
        for x in re.findall(r'^(?:attach|url)(?:;[^:\r\n]{0,200})?:([^\r\n]{1,1000})', re.sub(r'\r?\n[ \t]', '', text), re.M | re.I)[:200]:
            if x.strip().lower().startswith(('file:', '\\\\', '//')) and far_address(x):
                add(r, 25, 'calendar entry that opens a program or a file on a computer on the internet')
                break
    elif re.search(r'<command>\s{0,20}[^\s<]', text, re.I):
        for x in re.findall(r'<mappedfolder>(.{0,2000}?)</mappedfolder>', text, re.I | re.S)[:50]:
            folder = re.search(r'<hostfolder>\s{0,20}([^<]{1,300}?)\s{0,20}</hostfolder>', x, re.I)
            if folder and _WHOLE.fullmatch(folder[1]) and not re.search(r'<readonly>\s{0,20}true', x, re.I):
                add(r, 25, 'gives a Windows Sandbox that runs a command the right to change your own files')
                break


def handed_commands(r, data, name, ctx=None):
    """Rates the commands that a scheduled task, a build, the install script of a package or a program in another language hands
    to Windows, with the rules for running code (coderules.handed cuts them out)."""
    import coderules as C
    text = get_text(data, 8 * MB, True)
    found = C.handed(name, text)
    if found:
        before = len(r['reasons'])
        rate_code(r, '\n'.join(found), ctx=ctx)
        if (ext_of(name) in C.MARKUP or C.build_kind(name) in ('lines', 'quotes') or ext_of(name) in ('gradle', 'groovy')) and any(x[0] >= 25 and 'fetched from the internet' in x[1] for x in r['reasons'][before:]) and any(_NO_WINDOW.search(x) for x in found):
            add(r, 20, 'hides the window of a command that fetches code when a project is built or opened')
        if C.build_kind(name) == 'told' and len(r['reasons']) > before:
            r['details']['what it is'] = 'instructions for an AI assistant, which may run these commands without asking'
        for x in found:
            handed_signs(r, x[:8000])
        for x in [hidden for x in found for hidden in hidden_commands(x, False)[:5]][:50]:
            rate_code(r, x, ctx=ctx)
            hidden_code(r, x, 'ps1', ctx)
        hidden_code(r, '\n'.join(found), 'ps1', ctx)
    if ext_of(name) in ('php', 'rb', 'pl', 'ts', 'mts', 'cts') and _RUNS_SOMETHING.search(text):       # (the others come here from analyze_script, which does this itself)
        hidden_code(r, text, ext_of(name), ctx)
    code = C.code_in(name, text)
    for pts, why in (C.csharp_signs(code) or C.table_signs(code, C.CS_RULES)) if code else ():
        add(r, pts, why)


def web_door(r, data, name, ext, kind):
    """A back door for a web server (webdoor.py): a page, a picture with a page inside it, or the settings that have such a picture run."""
    import webdoor
    if kind in ('pe', 'zip') or len(data) > 8 * MB:
        return
    found = []
    if ext in ('jpg', 'jpeg', 'png', 'gif', 'ico', 'bmp', 'webp'):
        found = webdoor.hidden_page(data)
    elif ext in webdoor.EXTS and kind in ('other', 'web', 'script'):
        found = webdoor.signs(ext, get_text(data, 2 * MB, True))
    elif name.lower().endswith(('htaccess', '.user.ini', 'php.ini', 'httpd.conf', 'apache2.conf')):
        found = webdoor.server_settings(name, get_text(data, MB, True))
    for pts, why in found:
        if why not in [x[1] for x in r['reasons']]:
            add(r, pts, why)


def installer_source(r, data, ext, ctx):
    """The script an installer is built from, rated by what the finished installer would do."""
    import setupscript
    installer_steps(r, *setupscript.lines(ext, get_text(data, 4 * MB, True)), (), ctx)


def msi_steps(r, data, ctx):
    """The actions and registry entries of an installer package (msitable.py)."""
    import msitable
    try:
        got = msitable.lines(data, cut := [])
        if cut:
            incomplete(r, 'not every step of this installer was checked (too many)', 0)
    except (struct.error, IndexError, ValueError, ZeroDivisionError, TypeError, LookupError, AttributeError):
        got = None
        incomplete(r, 'the steps of this installer could not be read', 0)
    if got:
        installer_steps(r, *got, ctx, 'installs')


def installer_steps(r, found, own, scripts, ctx, does='builds an installer that'):
    """Rates the steps of an installer. scripts: [(kind, text)] of whole scripts that it runs."""
    import setupscript
    rated = new_result('')
    scripts = list(dict.fromkeys(scripts))
    if len(scripts) > 200:
        incomplete(r, 'not every script in this installer was checked (too many)', 0)
    for kind, text in scripts[:200]:                       # (a script says what it does in more than one place: rated like a file)
        one = new_result('')
        analyze_blob(one, 'script.' + kind, text[:1 * MB].encode('utf-8', 'replace'), ctx or new_ctx(), 1)
        finalize(one)
        if one['score'] >= 45:
            own = own + [(min(one['score'], 75), 'runs a script while it installs that ' + max(one['reasons'], key=lambda x: x[0])[1][:120])]
            break
    for k in range(0, len(found), 2000):
        if k and ctx and ctx_expired(ctx):
            incomplete(r, 'not all of the steps in this file were checked (time limit)')
            break
        rate_code(rated, '\n'.join(found[k:k + 2000]), ctx=ctx)
    if any(x[1].startswith('runs text it') for x in rated['reasons']) and setupscript.unseen(found):
        own.append((20, ('builds an installer that fetches' if does != 'installs' else 'fetches') + ' code and runs it without a window'))
    have = {x[1] for x in r['reasons']}
    # Only what no ordinary installer does: fetching, services, the firewall and the like are everyday work for one
    for pts, why in dict.fromkeys([(x[0], x[1]) for x in rated['reasons'] if x[0] >= 45 or x[1].startswith(('makes a hidden script', 'tries to switch off', 'runs text it'))] + own):
        if why not in have:
            have.add(why)
            add(r, pts, why)


def ordered(r, data, name):
    """Rates what a file tells an AI assistant in plain words, and a build recipe that gives all keys away (assistant.py)."""
    import coderules as C
    told = C.build_kind(name) == 'told'
    if not told and not (ext_of(name) in ('yml', 'yaml') and re.search(rb'tojson\(\s{0,3}secrets', data[:MB], re.I)):
        return
    import assistant
    for pts, why in (assistant.orders if told else assistant.recipe)(get_text(data, MB, True)):
        add(r, pts, why)


def fetched_and_run(r, ext, texts):
    """Rates a program that fetches code and runs it in its own language, or sends the keys of a programmer away (fetchrun.py)."""
    import fetchrun
    import listeners
    import orders
    import settle
    import stash
    import winmem
    out = {}
    for x in texts:
        for pts, why in fetchrun.signs(ext, x) + listeners.signs(ext, x) + orders.signs(ext, x) + settle.signs(ext, x) + winmem.signs(ext, x) + stash.signs(ext, x):
            out[why] = max(pts, out.get(why, 0))
    fetchrun.forget()
    for why, pts in out.items():
        if why == fetchrun.SAVES['open'][1]:                            # (installers do this too: together with the older rules still Medium)
            pts = min(pts, max(40 - sum(x[0] for x in r['reasons'] if x[0] > 0), 0))
        if pts and why not in [x[1] for x in r['reasons']]:
            add(r, pts, why)


def started_from_source(r, ext, name, text):
    """Rates program text (Go, Rust, C#, Java, Lua) that fetches a program and starts it (srcfetch.py)."""
    import orders
    import fetchrun
    import settle
    import srcfetch
    import stash
    import winmem
    for pts, why in srcfetch.signs(ext, text, name) + orders.signs(ext, text) + settle.signs(ext, text) + winmem.signs(ext, text) + stash.signs(ext, text):
        if why not in [x[1] for x in r['reasons']]:
            add(r, pts, why)
    fetchrun.forget()


def sent_by_a_script(r, ext, texts):
    """Rates a script of Windows that sends keys, sign-ins or wallets away, or obeys a stranger (shellthief.py)."""
    import settle
    import shellthief
    import stash
    import winmem
    for x in texts:
        stays = [y for code in shellthief._scripts(ext, x) for y in settle.signs('vbs', code)] if ext in shellthief.HOSTS else []
        if ext != 'js':                         # (fetched_and_run has asked the three about the same texts of a .js file)
            stays += ([] if ext in shellthief.HOSTS else settle.signs(ext, x)) + winmem.signs(ext, x) + stash.signs(ext, x)
        for pts, why in shellthief.signs(ext, x) + stays:
            if why not in [y[1] for y in r['reasons']]:
                add(r, pts, why)


def taken_from_pages(r, texts):
    """Rates a script of a browser extension or a page that sends cookies, keys or passwords away, or swaps wallet addresses (pagethief.py)."""
    import pagethief
    have = {x[1] for x in r['reasons']}
    for x in texts:
        for pts, why in pagethief.signs(x):
            if why not in have:
                have.add(why)
                add(r, pts, why)


def started_by_itself(r, data, name, ctx=None):
    """Rates the commands that a project folder starts unasked: opened in an editor, used by an AI assistant, by Git (openers.py)."""
    import openers
    if len(data) > openers.MOST and openers.kind_of(name):          # (wanted() leaves such a file out)
        cut_short(r, 'this file is too large, so commands in it that start by themselves were not checked')
    if not openers.wanted(name, data):
        return
    when, found = openers.started(name, get_text(data, openers.MOST, True))
    if not found:
        return
    before = len(r['reasons'])
    for pts, why in openers.signs(when, found):
        add(r, pts, why)
    own = new_result('')
    handed_commands(own, '\n'.join(found).encode('utf-8', 'replace'), 'x.sh', ctx)
    for x in found:
        unix_script(own, x.encode('utf-8', 'replace'), 'x.sh', ctx)
    have = {y[1] for y in r['reasons']}
    for x in own['reasons']:
        if x[1] not in have:
            add(r, *x)
    if sum(y[0] for y in r['reasons'] if y[0] > 0) >= 20:
        r['details']['when it starts'] = when
        if len(r['reasons']) == before or not any(when in y[1] for y in r['reasons']):
            add(r, 20, 'starts this ' + when)


def unix_script(r, data, name, ctx=None):
    """Rates a shell script for Linux, macOS or Git Bash by what it would do (unixcode.py), and what is hidden in it."""
    import unixcode
    import undisguise as U
    text = get_text(data, 8 * MB, True)
    found, texts = unixcode.signs(text, ABUSED_HOSTS)
    if _DECODES_SH.search(text) and len(text) <= 300_000:                  # (what is encrypted, or put together in some other way)
        for how, x in U.layers(text, 'sh', ctx and ctx['deadline'])[:20]:
            more = [y for y in unixcode.signs(x, ABUSED_HOSTS)[0] if y[0] >= 45]
            found += more + ([(20, 'hides what it does (' + how + ')')] if more else [])
            texts.append(x)
    for why in dict.fromkeys(why for _, why in found):
        add(r, max(pts for pts, y in found if y == why), why)
    for x in texts[:20]:                                                # (Windows' own tools can be started from Git Bash and WSL)
        before = len(r['reasons'])
        handed_commands(r, x.encode('utf-8', 'replace'), 'x.sh', ctx)
        if len(r['reasons']) > before and not any(y[1].startswith('hides what') for y in r['reasons']):
            add(r, 20, 'hides what it does (decoded and run at once)')


_DECODES_SH = re.compile(r'\bopenssl\b|\bbase64\b|\bxxd\b|\beval\b|\bpython|\bperl\b')
_LOADED_POINTS = {'runs': (55, 'starts a program or command as soon as it is loaded'),
                  'code': (50, 'runs Python code of its own as soon as it is loaded'),
                  'fetches': (30, 'reaches the internet as soon as it is loaded'),
                  'changes': (25, 'opens, changes or deletes files as soon as it is loaded')}


def analyze_pickle(r, data, start, name, ctx, depth):
    """Saved Python objects, and with them most AI models: loading one runs what it says (see pickled.py)."""
    import pickled
    walk = pickled.Walk(data, start, lambda: ctx_expired(ctx))
    calls = walk.calls if walk.whole else walk.calls + pickled.later(data, walk.at)
    if not walk.whole and not calls:
        if walk.steps < pickled.STEPS_MAX and not ctx_expired(ctx):
            return                      # no pickle after all, or one with the bytes of arrays between its steps (joblib)
        incomplete(r, 'not every step of this saved Python object was followed (limit)')
        return
    if not calls:
        used = sorted({x.split('.')[0] for x in walk.names} - {'?'})
        if used:
            r['details']['saved Python object'] = f'uses {", ".join(used[:6])}{" and more" if len(used) > 6 else ""}'
        return
    loaded_calls(r, calls, 'saved Python object (such as an AI model)', name, ctx, depth)


def loaded_calls(r, calls, what, name, ctx, depth):
    """Rates what runs when a file is loaded: [(name of the function, its kind, [texts it is given])]."""
    import pickled
    worst = {}
    for f, kind, texts in calls:
        worst.setdefault(kind, []).append(f)
    # What a pickle calls first is its strongest sign. The others say more about the same thing.
    for i, kind in enumerate(sorted(worst, key=lambda k: -_LOADED_POINTS[k][0])):
        pts, text = _LOADED_POINTS[kind]
        add(r, pts if not i else 10, f'{what} that {text}: {", ".join(dict.fromkeys(worst[kind]))[:100]}', True)
    # What it runs is text in it: rated like a script. The commands and the code each count once more by what they do.
    for kind, ext in (('runs', 'cmd'), ('code', 'py')):
        text = '\n'.join(x if isinstance(x, str) else x.decode('utf-8', 'replace') for _, k, got in calls if k == kind for x in got
                         if not isinstance(x, pickled.Name))
        if text.strip():
            code = text.encode('utf-8', 'replace')[:4 * MB]
            carried_files(r, code, f'{name}.{ext}', analyze_script(r, code, f'{name}.{ext}', ctx), ctx, depth)


def analyze_scene(r, data, name, ctx, depth):
    """The scripts in a Blender scene (see blendfile.py)."""
    import blendfile
    found, whole = blendfile.scripts(data, lambda: ctx_expired(ctx))
    if not whole:
        incomplete(r, 'not all of this Blender scene could be read (damaged, or too large)')
    if found:
        r['details']['scripts in the scene'] = str(len(found))
    code = b'\n'.join(found)[:32 * MB]
    # Formulas move things by numbers. One that brings in such a module is there to run something. (Those that are only a line of a
    # script are rated with it. Looking for that takes long, so many of them are looked for as whole lines only.)
    have = set(blendfile.formulas(code))
    odd = [x for x in blendfile.formulas(data, lambda: ctx_expired(ctx)) if x not in have]
    odd = [x for k, x in enumerate(odd) if k >= 50 or x not in code]
    if odd:
        add(r, 45, 'a formula in this Blender scene runs Python code that reaches outside Blender', True)
        code += b'\n' + b'\n'.join(odd)[:4 * MB]
    if code.strip():
        carried_files(r, code, name + '.py', analyze_script(r, code, name + '.py', ctx), ctx, depth)


_TEMPLATE_EXT = {'jinja', 'jinja2', 'j2'}


def analyze_loaded(r, data, name, ctx, depth):
    import blendfile
    import pickled
    if blendfile.is_scene(bytes(data[:32])):
        analyze_scene(r, data, name, ctx, depth)
        return
    start, what = pickled.start(data, ext_of(name))
    if start is not None:
        analyze_pickle(r, what, start, name, ctx, depth)
        return
    ext, head = ext_of(name), bytes(data[:8])
    if ext == 'json' or ext in _TEMPLATE_EXT or head == b'\x89HDF\r\n\x1a\n' or head[:4] == b'GGUF':
        import modelcode
        calls, number = modelcode.layers(data) if ext == 'json' or head[:4] == b'\x89HDF' else ([], 0)
        if number:
            r['details']['AI model'] = f'has {number} layer{"s" if number > 1 else ""} with Python code of its own'
        if calls:
            loaded_calls(r, calls, 'AI model with Python code in one of its layers', name, ctx, depth)
        if modelcode.template(data, name, ext):
            add(r, 55, 'template of an AI model that breaks out of its limits to run code as soon as the model is used', True)


def python_inside(data, ext):
    """The Python code in a file that is no .py: the lines of a .pth file that Python runs by itself every time it starts,
    and the cells of a notebook."""
    if ext == 'pth':
        text = bytes(data).decode('utf-8', 'replace')
        return '\n'.join(x for x in text.splitlines() if x.startswith(('import ', 'import\t')))
    try:
        book = json.loads(bytes(data).decode('utf-8', 'replace'))
        cells = [c['source'] for c in book['cells'] if c.get('cell_type') == 'code']
        return '\n'.join(''.join(c) if isinstance(c, list) else str(c) for c in cells)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return ''


_SHOWS_COMMANDS = {'js', 'mjs', 'cjs', 'py'}


def _without_makers_commands(data):
    """JavaScript or Python without the commands with which well-known tools are installed, word for word: pages about a tool show them. All else
    is rated as it stands."""
    global _MAKERS_COMMANDS
    if b'://' not in data or b'|' not in data and b'lock]::' not in data:
        return data
    if not _MAKERS_COMMANDS:
        address = '["\']?' + _MAKERS_OWN.pattern + _STAYS_THERE + r'[^\s"\'`|;$\\]{0,200}["\']?\s{0,5}\|\s{0,5}'
        plain = '["\']?' + _MAKERS_OWN.pattern + _STAYS_THERE + r'[^\s"\'`|;$\\()]{0,200}["\']?\s{0,3}'
        _MAKERS_COMMANDS = tuple(re.compile(x.encode(), re.I) for x in (
            _APP_MAKERS.pattern,
            r'\bcurl\s{1,5}(?:-(?:[fsl]{1,6}|o-|-fail|-silent|-show-error|-location|-tlsv1\.2)\s{1,5}){0,6}' + address + r'(?:ba|z)?sh(?:\s{1,3}-s(?:\s{1,3}--(?:\s{1,3}--[\w-]{1,30}){0,5})?)?(?!\w)(?!\s{0,5}[\w./-])',
            # spoken of only: three dots are no address
            r'\b(?:iwr|irm|curl|wget)\s{1,5}(?:-\w{1,20}\s{1,5}){0,4}(?:\.{3}|<[\w -]{1,20}>)\s{0,5}\|\s{0,5}(?:iex|(?:ba|z)?sh)\b',
            # the same for PowerShell where the script gets options: & ([scriptblock]::Create((iwr -useb <address>))) -Option
            r'&\s{0,5}\(\s{0,3}\[scriptblock\]::create\(\s{0,3}\(?\s{0,3}(?:iwr|irm|invoke-webrequest|invoke-restmethod)\s{1,5}(?:-(?:useb|usebasicparsing|uri)\s{1,5}){0,3}'
            + plain + r'(?:\)(?:\.content)?\s{0,3})?\)\s{0,3}\)'))
    low = data.lower()                          # (speed only: each of them has one of these words in it)
    for x, words in zip(_MAKERS_COMMANDS, ((b'irm', b'iwr', b'invoke-'), (b'curl',), (b'iwr', b'irm', b'curl', b'wget'), (b'[scriptblock]::create',))):
        if any(w in low for w in words):
            data = x.sub(b' ', data)
    return data


_MAKERS_COMMANDS = ()


def analyze_script(r, data, name, ctx=None):
    """Rates a script. Returns the texts that were hidden in it."""
    import embedded
    ext = ext_of(name)
    if ext in _SHOWS_COMMANDS:
        data = _without_makers_commands(bytes(data[:32 * MB]))
    full = embedded.without(get_text(data, 32 * MB), data[:32 * MB])
    texts = []
    if ext in ('ahk', 'au3'):
        # "ahk_exe chrome.exe" names a window, it starts nothing. And these two languages have no other way to ask a web
        # service something than the objects that count as a sign of a downloader in a Windows script, so here they are
        # rated as any other language's ordinary download call.
        full = _WEB_OBJECT.sub('urllib.request', _AHK_WINDOW.sub('ahk_exe', full))
    if ext in SCRIPT_MORE:
        # "Win+Right: next window" is how these scripts describe their own hotkeys. A lure that asks people to press keys
        # is on a web page or in a document; whoever runs one of these has no need for it any more.
        full = _HOTKEY_TEXT.sub('hotkey', full)
        # "Local State" is also where a browser lists its profiles (VS Code's own helper for browsers reads that), and
        # "local state =" is how Lua code starts. The file matters to a thief only for the key kept in it.
        if not _STATE_KEY.search(full):
            full = full.replace('local state', 'localstate')
    elif _LISTS_PROFILES.search(full) and not _STATE_KEY.search(full) and not _LOGIN_DATA.search(full):
        full = full.replace('local state', 'localstate')        # (Playwright and others: which profile was used last?)
    big = big_program(ext, full)
    if big and 'local state' in full:
        # (the same in a large program, where the words for it may be about something else, megabytes away)
        def named(m, s=full):
            near = s[max(m.start() - 3000, 0):m.end() + 3000]
            return 'localstate' if _LISTS_PROFILES.search(near) and not _STATE_KEY.search(near) and not _LOGIN_DATA.search(near) else m[0]
        full = _LOCAL_STATE.sub(named, full)
    t = full[:4 * MB]
    narrow = narrow_text(data, full, 32 * MB)
    for x in (full, narrow):
        if x and big:
            rate_parts(r, x, ctx)
        elif x or x is full:
            analyze_script_text(r, x[:4 * MB], ctx=ctx)
    if narrow:
        t += '\n' + narrow[:4 * MB]
    if ext in ('bat', 'cmd') and data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        # cmd.exe does not know this mark: it reads the file byte by byte and runs it, while a UTF-16 reader sees gibberish
        as_bytes = bytes(data[2:4 * MB]).replace(b'\0', b'')
        code = as_bytes.decode('latin1')
        analyze_script_text(r, code.lower(), ctx=ctx)
        strong_signs(r, code.lower(), ctx)
        if 'powershell' in code.lower() or 'pwsh' in code.lower():
            encoded_commands(r, as_bytes, ctx)
        hidden_code(r, code, ext, ctx)
        if len(data) > 4 * MB:
            incomplete(r, 'only the first 4 MB of this batch file was read')
    if ext in _SHELL_RUNS and (ext != 'js' or _SCRIPT_HOST.search(full)) and not big:
        import coderules as C
        for x in (full, narrow):
            if x:
                strong_signs(r, x, ctx)
        if 'powershell' in full or 'pwsh' in full:
            encoded_commands(r, data, ctx)
        fetched = C.DOWNLOADS | {SCRIPT_RULES[0][1]}
        if ext in C.SHELL_ENDINGS and len(full) <= 64 * KB and any(x[1] in fetched for x in r['reasons']) and makers_own_download(full):
            # (then a task for a hidden script of its own is an administrator's work, too, unless the folder is a hiding place)
            everyday = not re.search(C.LOOSE, full)
            r['reasons'] = [(12, x[1], x[2]) if x[1] == C.STARTS and everyday else x for x in r['reasons'] if x[1] not in fetched]
            add(r, 5, "downloads a program from its maker's own site and starts it")
            r['makers_own'] = True
    if ext in ('py', 'pyw') or ext in ('js', 'mjs', 'cjs') and not browser_extension(r['path'], full):
        import coderules as C
        for i in range(0, max(len(full), 1), C.MOST - 8 * KB):
            if out_of_time(ctx):
                break
            for pts, why in C.table_signs(full[i:i + C.MOST], C.JS_RULES if ext.endswith('js') else C.PY_RULES):
                add(r, pts, why)
    if ext in ('py', 'pyw', 'js', 'mjs', 'cjs', 'lua', 'au3', 'ahk') and not (ext.endswith('js') and browser_extension(r['path'], full)):
        handed_commands(r, data, name, ctx)
    if ext in _SHELL_RUNS | {'py', 'pyw', 'mjs', 'cjs', 'lua', 'au3', 'ahk'} and not (ext.endswith('js') and browser_extension(r['path'], full)):
        texts = hidden_code(r, get_text(data, 8 * MB, True), ext, ctx)
    if ext in ('py', 'pyw', 'js', 'mjs', 'cjs') and not (ext.endswith('js') and browser_extension(r['path'], full)):
        fetched_and_run(r, ext, [get_text(data, 8 * MB, True)] + texts[:20])
    if ext in ('ps1', 'psm1', 'bat', 'cmd', 'vbs', 'ahk', 'au3', 'wsf', 'wsc', 'sct', 'hta', 'jse') or ext == 'js' and not browser_extension(r['path'], full):
        sent_by_a_script(r, ext, [get_text(data, 8 * MB, True)] + texts[:20])
    if ext == 'lua':
        import gamecode
        for pts, why in gamecode.signs(get_text(data, 4 * MB, True)):
            add(r, pts, why)
        started_from_source(r, ext, name, get_text(data, 8 * MB, True))
    if ext in ('js', 'mjs', 'cjs'):
        taken_from_pages(r, [get_text(data, 8 * MB, True)] + texts[:20])
    pup_checks(r, t.encode('utf-8', 'replace'))
    # The script host runs all of a script, so a payload after megabytes of comments must be read too. The rules are
    # linear, so the rest is checked in overlapping 4 MB windows.
    for x in (full, narrow) if not big else ():
        for i in range(4 * MB - 8 * KB, len(x), 4 * MB - 8 * KB):
            analyze_script_text(r, x[i:i + 4 * MB], ctx=ctx)
    if big and any(x[1] == SCRIPT_RULES[0][1] for x in r['reasons']):
        r['reasons'] = [x for x in r['reasons'] if x[1] != SCRIPT_RULES[0][1]]
        add(r, 0, 'has words for downloading and for starting programs, as many large programs do')
    elif big and any(x[1] == DOWNLOAD_AND_STARTS[1] for x in r['reasons']) and sum(x[0] for x in r['reasons'] if x[0] > 0) <= 20:
        # (next to one more sign that means as little: Medium takes something that is not in every other large program)
        r['reasons'] = [x for x in r['reasons'] if x[1] != DOWNLOAD_AND_STARTS[1]]
        add(r, 5, DOWNLOAD_AND_STARTS[1])
    if ext in ('url', 'website'):
        # (Windows takes away quotes and control characters round a value, and a path without "file:" is one, too)
        t = re.sub(r'^[\x00-\x09\x0b-\x20]*(url|iconfile|workingdirectory)[\x00-\x09\x0b-\x20]*=[\x00-\x09\x0b-\x20"\']*', r'\1=', t.replace('\r', '\n'), flags=re.M)
        t = re.sub(r'^(url|iconfile)=(?=[a-z]:[\\/])', r'\1=file:///', t, flags=re.M)
        folder = re.search(r'^workingdirectory=([^\n"\']{1,1000})', t, re.M)
        if folder and far_address(folder[1]) and re.search(r'^url=file:/{0,3}[a-z][:|]', t, re.M):
            add(r, 45, FAR_FOLDER)
        for u in re.findall(r'^url=(file:/{0,3}[a-z][:|][^\n]{0,1000})', t, re.M)[:20]:
            if ' ' in u and ext_of(re.split(r'["\'?#]', u)[0].strip()) in DANGEROUS:
                add(r, 10, 'internet shortcut that starts a program or script on this PC instead of opening a website')
    if ext in ('url', 'website', 'scf') or 'iconfile=' in t:
        for u in re.findall(r'(?:url|iconfile)\s*=\s*(\S+)', t):
            if _LOCAL_FILE.match(u):
                if ext_of(re.split(r'[?#]', u)[0]) in DANGEROUS:
                    add(r, 10, 'internet shortcut that starts a program or script on this PC instead of opening a website')
            elif u.startswith(('file:', '\\\\', '//')) or re.match(r'^\\\\', u):
                add(r, 25, 'points to a network share - opening the folder can leak your Windows login hash')
                if ext in ('url', 'website') and officeways.far_program(u):
                    add(r, 25, officeways.FAR_START)
            elif u.startswith('http'):
                judge_url(r, u, 'opens', True)
    if ext in ('url', 'website'):
        for u in re.findall(r'^[^\S\n]{0,20}url[^\S\n]{0,20}=[^\S\n]{0,20}([^\r\n]{1,2000})', t, re.M)[:20]:
            found = tool_link(u)
            if found and (found[1] or 'search' not in found[0]):            # (a saved search on this PC is nothing to report)
                add(r, 30, f'internet shortcut that opens a Windows tool through a "{found[0]}:" address'
                           + (' with a file on another computer' if found[1] else '') + ' - used to run or disguise malware')
                break
    import oddfiles
    for pts, why in oddfiles.signs(ext, t):
        add(r, pts, why)
    if ext == 'settingcontent-ms' and 'deeplink' in t:
        add(r, 30, 'settings shortcut that can launch a program')
    if ext == 'appinstaller' and re.search(r'uri\s*=\s*["\']https?:', t):
        add(r, 15, 'installs an app straight from a website (App Installer abuse)')
    if ext == 'reg':
        import regfile
        every = regfile.entries(get_text(data, 4 * MB, True))
        if 4 * MB < len(data) <= SCRIPT_READ:          # (past that, the size of the script is said)
            cut_short(r, 'what this registry file writes was only checked in its first 4 MB')
        found = regfile.unusual(every)
        telling, all_of_it = regfile.most_telling(found)
        if not all_of_it:
            incomplete(r, f'this registry file is so long that only {len(telling):,} of its {len(found):,} entries were checked')
        rated = new_result('')
        lines = regfile.commands(telling)
        for k in range(0, len(lines), 2000):
            if k and ctx and ctx_expired(ctx):
                incomplete(r, 'not all of the entries in this file were checked (time limit)')
                break
            rate_code(rated, '\n'.join(lines[k:k + 2000]), ctx=ctx)
        if len(found) < len(every) and not any(x[1] == regfile.AROUND for x in rated['reasons']):
            r['reasons'] = [x for x in r['reasons'] if x[1] != regfile.AROUND]         # (the text names such a place, but writes back what Windows has there)
        have = {x[1] for x in r['reasons']}
        for pts, why in dict.fromkeys([(x[0], x[1]) for x in rated['reasons']] + regfile.signs(found)):
            if why not in have:
                have.add(why)
                add(r, pts, why)
        if regfile.touches(found) or re.search(r'\[-[^\]\n]{0,300}(?:\\image file execution options|\\winlogon|\\windows defender)', t):
            add(r, 30, 'registry file that changes start-up, Winlogon, Defender or COM settings')
        elif re.search(r'(\\run\]|\\runonce\]|inprocserver32)', t):
            add(r, 5, 'registry file that has a program start with Windows, or registers a part of one')
    if ext == 'hta':
        add(r, 15, 'HTML application (.hta) - runs with full access, rarely used by legitimate software')
    if ext == 'js' and browser_extension(r['path'], full):
        # A browser runs this, and what a browser runs can start no command. Lists of bad sites are full of such words.
        r['reasons'] = [x for x in r['reasons'] if x[1] not in _NEEDS_WINDOWS]
    if ext in ('vbs', 'vbe', 'js', 'jse', 'wsf') and r['kind'] == 'script' and not (big and sum(x[0] for x in r['reasons']) < 30):
        add(r, 5, 'Windows script file (.{}) - a favourite malware format'.format(ext))
    if ext == 'vbe' or ext == 'jse':
        add(r, 10, 'encoded script (.' + ext + ') - hides its code on purpose')
    return texts or []


FAR_FOLDER = 'starts a program on this PC in a folder on another computer, from which the program then takes its files'


# Addresses that open a tool of Windows instead of a page, and such an address that names a file on another computer: Windows
# then signs in there by itself. (A name with a dot only: "\\\\server" is one in your own network. Text in lower case.)
_TOOL_LINK = re.compile(r'(ms-msdt|search-ms|ms-officecmd|ms-search|ms-appinstaller)\s{0,3}:')
_FAR_LINK = re.compile(r'(search(?:-ms)?|shell|ms-[a-z]{2,30}|microsoft-edge)\s{0,3}:(?:[^"\'<>\r\n]{0,300}?[=:|])??'
                       r'(?:(?:\\|%5c){2,4}|file:(?://|/{4,5})(?!/))([\w-]{1,63}(?:\.[\w-]{1,63}){1,9})')
_LOCAL_FILE = re.compile(r'file:(?://localhost/|/{0,3})[a-z][:|]')


_PAGE_LINK = re.compile(r'(?:href|src|url|location(?:\.href)?|window\.open)\s{0,5}[=(]\s{0,5}["\']?\s{0,5}'
                        r'((?:search|shell|ms-|microsoft-edge)[^"\'<>\r\n]{1,600})')


def tool_link(u):
    """(the tool, does the address name a file on another computer?) for an address that opens a tool of Windows, else None."""
    far = _FAR_LINK.match(u)
    if far and not private_ip(far[2]) and not far[2].endswith(('.local', '.localhost', '.lan', '.internal')):
        return far[1], True
    m = _TOOL_LINK.match(u)
    return (m[1], False) if m else None


# (not past another cmd, which is then the one that counts: a text full of that word would be read 300 times over)
_CMD_RUNS = r'cmd(\.exe)?\b(?:(?:(?!cmd\b)[^|&;]){0,300}?(?<![\w:]))?\s*/[ckr](?![\w\\/.-])'


def lnk_parts(b, folder=False, picture=False):
    """(target, arguments) of a shortcut as Windows reads them, or None when it is not built like one. The target is '' when
    the shortcut names it in a way that is not a plain path. folder: with the folder it starts in as a third,
    picture: and where its picture comes from as a fourth."""
    def text(o, wide):
        n = struct.unpack_from('<H', b, o)[0]
        end = o + 2 + n * (2 if wide else 1)
        if end > len(b):
            raise ValueError
        return b[o + 2:end].decode('utf-16-le' if wide else 'mbcs' if os.name == 'nt' else 'latin1', 'replace'), end
    try:
        if b[:20] != bytes.fromhex('4c0000000114020000000000c000000000000046'):
            return None
        flags, o, target, args = struct.unpack_from('<I', b, 20)[0], 76, '', ''
        if flags & 1:                                               # the list of folders and files that lead to the target
            o += 2 + struct.unpack_from('<H', b, o)[0]
        if flags & 2:
            size, head, kinds, _, base = struct.unpack_from('<IIIII', b, o)
            if kinds & 1 and 28 <= base < size:
                target = b[o + base:o + size].split(b'\0', 1)[0].decode('mbcs' if os.name == 'nt' else 'latin1', 'replace')
            if kinds & 1 and head >= 36:
                at = o + struct.unpack_from('<I', b, o + 28)[0]
                wide = re.match(rb'(?:[^\0]\0|[^\0][^\0]|\0[^\0])*', b[at:o + size])
                target = wide.group().decode('utf-16-le', 'replace') or target
            o += size
        works_in = icon = ''
        for bit in (4, 8, 16, 32, 64):                              # description, relative path, working folder, arguments, icon
            if flags & bit:
                s, o = text(o, flags & 128)
                args = s.split('\0', 1)[0] if bit == 32 else args       # (Windows stops there, too)
                works_in = s if bit == 16 else works_in
                icon = s if bit == 64 else icon
        return (target, args, works_in, icon) if picture else (target, args, works_in) if folder else (target, args)
    except (struct.error, ValueError):
        return None


def _item_name(b):
    """The file name in one entry of the list of folders and files that leads to a shortcut's target, or ''."""
    if len(b) < 16 or b[2] & 0x70 != 0x30:
        return ''
    at, name = struct.unpack_from('<H', b, len(b) - 2)[0], b''
    if 16 <= at <= len(b) - 20 and b[at + 4:at + 8] == b'\x04\0\xef\xbe':      # the long name; older Windows wrote less in front of it
        form = struct.unpack_from('<H', b, at + 2)[0]
        o = at + (46 if form >= 9 else 42 if form >= 8 else 38 if form >= 7 else 20)
        name = re.match(rb'(?:[^\0]\0|[^\0][^\0]|\0[^\0])*', b[o:])[0]
    if name:
        return name.decode('utf-16-le', 'replace')
    if b[2] & 4:
        return re.match(rb'(?:[^\0]\0|[^\0][^\0]|\0[^\0])*', b[14:])[0].decode('utf-16-le', 'replace')
    return b[14:].split(b'\0', 1)[0].decode('mbcs' if os.name == 'nt' else 'latin1', 'replace')


def lnk_targets(b):
    """Every program or file that a shortcut names as its target, in the order in which Windows believes them: the path with
    %variables%, the list of folders and files (only the last name of it), the plain path. They can be made to differ."""
    out = []
    try:
        flags, o, plain = struct.unpack_from('<I', b, 20)[0], 76, (lnk_parts(b) or ('',))[0]
        last = ''
        if flags & 1:
            end = min(o + 2 + struct.unpack_from('<H', b, o)[0], len(b))
            o += 2
            while o + 2 <= end:
                n = struct.unpack_from('<H', b, o)[0]
                if n < 2:
                    break
                last, o = _item_name(b[o:o + n]), o + n
        for i in [m.start() for m in itertools.islice(re.finditer(rb'\x14\x03\0\0\x01\0\0\xa0', b), 4)] if flags & 0x200 else ():
            wide = re.match(rb'(?:[^\0]\0|[^\0][^\0]|\0[^\0])*', b[i + 268:i + 788])[0].decode('utf-16-le', 'replace')
            out.append(wide or b[i + 8:i + 268].split(b'\0', 1)[0].decode('latin1'))
            if out[-1].lower() == '%comspec%':              # (the one variable of Windows that is a program)
                out[-1] = '%windir%\\System32\\cmd.exe'
        out += [last, plain]
    except (struct.error, IndexError):
        pass
    return list(dict.fromkeys(x for x in out if x))


# What the makers of tools put into the Start menu: a prompt that runs one batch file, or loads one library of its own, or
# the removal of an installed program. Nothing else may be in the command.
_ONE_BATCH = re.compile(r'\s*(?:/[dqsaufev](?::\w+)?\s+){0,4}/[ckr]\s+"?[a-z]:\\[^"|&;<>^%!]{1,250}\.(?:bat|cmd)"?\s*', re.I)
_ONE_MODULE = re.compile(r'\s*(?:-noe\w*\s+)?-c(?:ommand)?\s+"?&\s*\{\s*import-module\s+"{1,3}([a-z]:\\[^"|&;<>`$]{1,250}\.dll)"{1,3}\s*;'
                         r'\s*enter-vsdevshell\s[\w -]{1,80}\}\s*"?\s*', re.I)
_ONE_BESIDE = re.compile(r'\s*-noexit\s+-command\s+"&\s*\{\s*import-module\s+appx\s*;\s*import-module\s+\.\\appxdebug\.dll\s*;\s*show-appxdebug\s*\}"\s*', re.I)
_REMOVES = re.compile(r'\s*/[xi]\s*\{[0-9a-f-]{36}\}\s*', re.I)


def code_of_shortcut(r, target, args, ctx=None):
    """Rates the code that a shortcut gives a program on its command line (python -c, node -e, mshta vbscript:, cmd /c), read the
    same way as on the command line of a running program. What the shortcut's own text has shown already is not said twice."""
    try:
        import syscheck                                             # (it imports this module, and it needs Windows)
    except ImportError:
        return
    own, said_already = new_result(''), {x[1].removeprefix('shortcut: ') for x in r['reasons']}
    for kind, code in syscheck.code_on_line('"' + target.replace('"', '') + '" ' + args):
        rate_given(own, kind, code, ctx)
    for pts, why, *_ in own['reasons']:
        if why not in said_already:
            add(r, pts, why)
    import coderules as C
    C.once(r)


def analyze_lnk(r, data, ctx=None):
    b = bytes(data[:2 * MB])
    target, args = lnk_parts(b) or ('', None)
    targets = lnk_targets(b) or [target]
    names = {re.split(r'[\\/]', x)[-1].lower() for x in targets}
    target = target or targets[0]
    # tabs and line breaks count as part of a string: shortcuts in the wild pad their command with those, not only
    # with spaces, and a string that stopped at the first one lost the command that follows the padding
    strs = [s.decode('utf-16-le', 'replace') for s in re.findall(rb'(?:[\x09-\x0d\x20-\x7e]\x00){4,}', b)]
    strs += [s.decode('latin1') for s in re.findall(rb'[\x09-\x0d\x20-\x7e]{6,}', b)]
    # (first the command as Windows puts it together: the program and its arguments can lie far apart, in either order)
    t = ' '.join(([x + ' ' + args for x in targets if x] if args else []) + strs).lower()
    r['details']['shortcut text'] = ' | '.join(' '.join(s.split()) for s in strs if len(s.strip()) > 3)[:300]
    # cmd takes other switches before the one that runs a command (/q /c, /v:on /c, /d /s /c), /r means /c, and a
    # real shortcut keeps its working folder between the program and its arguments. Searched with every run of spaces as
    # one space: _CMD_RUNS goes over the whole run from each of 300 places after each "cmd".
    flat = re.sub(r'\s+', ' ', t)
    hosted = re.search(r'(powershell|pwsh|' + _CMD_RUNS + r'|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|'
                       r'curl(\.exe)?|msiexec|forfiles|conhost)', flat)
    if hosted and not (args is not None and len(names) == 1 and (
                     not args.strip() or target.lower().endswith('\\msiexec.exe') and _REMOVES.fullmatch(args))):
        # (without arguments it only opens that program, like the PowerShell in everybody's Start menu)
        # "powershell -File C:\Scripts\backup.ps1" or "wscript C:\Scripts\logon.vbs" is how people make a shortcut to
        # their own script. It runs a file that Ellis rates by itself; nothing is hidden in the shortcut.
        plain = re.search(r'(powershell|pwsh)(\.exe)?\b[^|&;]{0,200}\s-file\s+"?[a-z]:\\[^|&;"]{1,260}\.ps1\b', t) \
            or re.search(r'(wscript|cscript)(\.exe)?"?\s+(//\w+\s+){0,3}"?[a-z]:\\[^|&;"]{1,260}\.(vbs|js|wsf)\b', t)
        module = _ONE_MODULE.fullmatch(args or '')
        beside = _ONE_BESIDE.fullmatch(args or '') and lnk_parts(b, True)[2] or ''       # (the folder that the module is taken from)
        alone = target.lower().endswith('\\cmd.exe') and _ONE_BATCH.fullmatch(args or '') or \
            target.lower().endswith('\\powershell.exe') and (module and not user_writable(module[1]) or
                                                           re.match(r'[a-z]:\\program files( \(x86\))?\\', beside, re.I) and '..' not in beside and not user_writable(beside))
        tricks = re.search(r'\s-e(nc|ncodedcommand)?\s|\s-c(ommand)?\s|-w(indowstyle)?\s+h|\biex\b|invoke-|https?:|'
                           r'frombase64|downloadstring|mshta|rundll32|regsvr32|certutil|bitsadmin|curl|msiexec|forfiles|'
                           r'conhost|' + _CMD_RUNS + r'|[|&;]', flat)
        if len(names) == 1 and (alone or plain and not tricks):
            add(r, 10, 'shortcut that runs a script file')
        else:
            add(r, 35, 'shortcut that runs a command line instead of opening a file')
    analyze_script_text(r, t, 'shortcut: ', ctx)
    if args and args.strip():
        for x in targets:
            strong_signs(r, (x + ' ' + args).lower(), ctx)
            encoded_commands(r, (x + ' ' + args).encode('utf-8', 'replace'), ctx)
            code_of_shortcut(r, x, args, ctx)
    import detour
    folder, icon = (lnk_parts(b, picture=True) or ('', '', '', ''))[2:]
    for pts, why in dict.fromkeys(y for x in targets[:5] for y in detour.signs(x, args, icon)):
        if why not in [x[1] for x in r['reasons']]:
            add(r, pts, why)
    if any(re.match(r'[a-z]:\\|%', x, re.I) for x in targets) and far_address(folder):
        add(r, 45, FAR_FOLDER)
    if len(names) > 1:
        add(r, 25, 'shortcut that names one program as its target but starts another: ' + ', '.join(x[-60:] for x in targets))
    if len(data) > 64 * KB:
        add(r, 12, f'unusually large shortcut ({human(len(data))}) - may carry a hidden payload')
    if re.search(r'\s{100}', t):
        add(r, 15, 'shortcut command padded with a long run of spaces, which pushes the real command out of view in Properties')
    if any(_HIDDEN_PROGRAM.search(_MENU.sub(' ', x.lower())) for x in strs) and not (len(names) == 1 and _signed_target(r, target) and not (args or '').strip()):
        add(r, 10, 'shortcut target is a program in a hidden user folder')


_HIDDEN_PROGRAM = re.compile(r'\\(?:appdata\\roaming|appdata\\local\\temp|temp|programdata)\\[^"|<>*?]{0,250}\.(?:exe|dll|vbs|js|bat|cmd|ps1)')
_MENU = re.compile(r'\\programdata\\microsoft\\windows\\start menu\\')


def _signed_target(r, target):
    """Is this a shortcut on a drive of this PC to a program there that has a valid signature?"""
    import ctypes
    if '!' in r['path'] or os.name != 'nt' or not re.match(r'[a-z]:\\', target, re.I) or ext_of(target) != 'exe' or \
            ctypes.windll.kernel32.GetDriveTypeW(target[:3]) != 3 or not os.path.isfile(target):
        return False
    return check_signatures([target]).get(target, ('',))[0] == 'Valid'


_TAG = re.compile(r'<[^<>]*>')
_UNSEEN = re.compile('[\u00ad\u200b-\u200f\u2060\ufeff]')


def shown_text(t):
    """About what a reader of this page sees: without the tags, with &nbsp; and the like as the characters they stand for."""
    import html
    x = _UNSEEN.sub('', html.unescape(_TAG.sub(' ', t)))
    shown = ' '.join(x.split())                 # (speed only: re.sub(r'\s+', ' ', x), which keeps one blank at each end)
    return (' ' * x[0].isspace() + shown + ' ' * x[-1].isspace() if shown else ' ') if x else ''


# A picture, font, sound or film kept inside the page itself: in the attribute or style that shows it, and starting like
# one. (Lower case, as all text here. In order: PNG, JPEG, GIF, RIFF (WebP, WAV), BMP, icon, WOFF2, WOFF, TrueType,
# OpenType, MP4 and AVIF, WebM, MP3, Ogg.)
_EMBEDDED = re.compile(
    r'(?P<at>(?:(?<=[\s"\'/:])(?P<attr>src|href|poster)\s{0,5}=\s{0,5}["\']?|\burl\(\s{0,5}(?:["\']|&quot;|&#39;)?)'
    r'data:(?:image|font|audio|video|application/(?:x-)?font)[\w./+-]{1,60}(?:;[\w.=-]{1,60}){0,3};base64,)'
    r'(?:ivborw0kggo|/9j/|r0lgod|uklgr|qk[0-3]|aaabaa|d09gmg|d09grg|aaeaaa|t1rutw|aaaa[a-z0-9+/][gwm2]z0exb|gkxfow|suqz|t2dnuw)'
    r'[a-z0-9+/=]{1000,}')                      # (short ones make no difference)
_NO_PICTURE = r'[^"\'`<>\n]{0,200}\.(?!(?:png|jpe?g|gif|webp|bmp|ico|svg|avif|mp[34]|webm|wav|ogg)\b)\w'
_SAVED_AS = re.compile(r'\sdownload\s{0,5}=\s{0,5}["\']?' + _NO_PICTURE)
_SAVES = r'(?:\.download\s{0,5}=|setattribute\s{0,5}\(\s{0,5}["\'`]download["\'`]\s{0,5},)'
_SAVES_AS = _SAVES + r'\s{0,5}["\'`]' + _NO_PICTURE
# Code that takes the data back out of a picture on the page
_READS = (r'\.(?:currentsrc|src)\b(?!\s{0,5}=[^=])|(?<!location)\.href\b(?!\s{0,5}=[^=])|getattribute\s{0,5}\(|backgroundimage|'
          r'\[\s{0,5}["\'`](?:currentsrc|src|href)["\'`]\s{0,5}\](?!\s{0,5}=[^=])')
_READS_ALL = _READS + r'|(?:inner|outer)html\b(?!\s{0,5}\+?=[^=])'
_READ_BACK = (Near(_READS, (300, 'any'), r'\bfetch\s{0,5}\(|xmlhttprequest|\.open\s{0,5}\('),
              Near(r'\bfetch\s{0,5}\(', (100, 'line'), r'\.(?:currentsrc|src|href)\b(?!\s{0,5}=[^=])|getattribute\s{0,5}\(|\[\s{0,5}["\'`](?:src|href)["\'`]'),
              Near(r'\.open\s{0,5}\(\s{0,5}["\'`]get["\'`]', (100, 'line'), _READS),
              Near(r'(?:textcontent|innertext)\b(?!\s{0,5}=[^=])', (300, 'any'), r'\batob\b'),
              Near(r'\batob\b', (300, 'any'), r'(?:textcontent|innertext)\b(?!\s{0,5}=[^=])'),
              # the address of a picture given to a link that saves it under another kind of name
              Near(r'\.href\s{0,5}=', (80, 'line'), r'\.(?:currentsrc|src)\b(?!\s{0,5}=[^=])', (300, 'any'), _SAVES, (0, 'any'),
                   r'\s{0,5}["\'`]' + _NO_PICTURE),
              Near(_SAVES_AS, (300, 'any'), r'\.href\s{0,5}=', (0, 'any'), r'[^=;\n]{1,80}\.(?:currentsrc|src)\b'),
              Near(_READS_ALL, (3000, 'any'), r'\batob\b'), Near(r'\batob\b', (3000, 'any'), _READS_ALL),
              Near(r'getimagedata\s{0,5}\(', (1500, 'any'), r'new\s{1,5}blob|createobjecturl'))


# What code needs to make bytes of base64 text or of an address. In a page that has any of it, a "picture" is taken for one
# only when its data is a whole picture: there are more ways to read an attribute than _READ_BACK can list.
_TO_BYTES = ('atob', 'frombase64', 'fetch', 'xmlhttprequest', 'getimagedata', 'uint8', 'arraybuffer', 'charcodeat', 'codepointat',
             'fromcharcode', 'axios', 'ajax', '$.get')
_BASE64_DATA = re.compile(rb';base64,([a-z0-9+/]{1000,})(={0,2})(?![a-z0-9+/=])', re.I)


def whole_picture(b):
    """True when the data of a picture, font or film ends where its own format says that it ends (up to 4 KB more is let
    through: some cameras and programs leave a note there). WebM, MP3 and Ogg are not followed: False."""
    n = len(b)

    def ends(at):
        return -1 <= n - at <= 4096

    def num(at, size=4, order='big'):
        return int.from_bytes(b[at:at + size], order)
    if b[:8] == b'\x89PNG\r\n\x1a\n':
        i = 8
        while i + 12 <= n:
            i, kind = i + 12 + num(i), b[i + 4:i + 8]
            if kind == b'IEND':
                return ends(i)
    elif b[:3] == b'\xff\xd8\xff':
        i = 2
        while i + 4 <= n and b[i] == 0xff:
            if b[i + 1] == 0xd9:                            # the end; a phone may put a second picture right behind it
                if ends(i + 2) or b[i + 2:i + 5] != b'\xff\xd8\xff':
                    return ends(i + 2)
                i += 4
            elif b[i + 1] == 0xff:
                i += 1
            elif b[i + 1] == 0xda:                          # the picture itself, up to the next mark that is not part of it
                m = re.compile(rb'\xff[^\x00\xd0-\xd7\xff]').search(b, i + 2 + num(i + 2, 2))
                i = m.start() if m else n
            else:
                i += 2 + num(i + 2, 2)
        return i + 2 == n and b[i:] == b'\xff\xd9'
    elif b[:4] == b'GIF8' and n > 13:
        i = 13 + (3 << (b[10] & 7) + 1 if b[10] & 0x80 else 0)
        while i + 10 < n and b[i] in (0x21, 0x2c):
            i += 2 if b[i] == 0x21 else 11 + (3 << (b[i + 9] & 7) + 1 if b[i + 9] & 0x80 else 0)
            while i < n and b[i]:
                i += b[i] + 1
            i += 1
        return b[i:i + 1] == b';' and ends(i + 1)
    elif b[:4] == b'RIFF':
        return ends(8 + num(4, 4, 'little'))
    elif b[:2] == b'BM':
        return ends(num(2, 4, 'little'))
    elif b[:4] == b'\0\0\1\0':
        at = range(6, 6 + 16 * min(num(4, 2, 'little'), 256), 16)
        return ends(max((num(i + 8, 4, 'little') + num(i + 12, 4, 'little') for i in at), default=0))
    elif b[:4] in (b'wOFF', b'wOF2'):
        return ends(num(8))
    elif b[:4] in (b'\0\1\0\0', b'OTTO'):
        return ends(max((num(i + 8) + num(i + 12) for i in range(12, 12 + 16 * min(num(4, 2), 256), 16)), default=0))
    elif b[4:8] == b'ftyp':
        i = 0
        while i + 8 <= n:
            size = num(i + 8, 8) if num(i) == 1 else num(i)
            if size < 8:
                break
            i += size
        return ends(i)
    return False


def whole_pictures(data):
    """The data (as text, lower case) of every whole picture that a page's file has in base64. Its bytes are needed for
    this: upper and lower case mean different things in base64."""
    import base64
    out = set()
    for m in _BASE64_DATA.finditer(bytes(data).replace(b'\0', b'')):
        try:
            if whole_picture(base64.b64decode(m.group(1) + b'=' * (-len(m.group(1)) % 4))):
                out.add((m.group(1) + m.group(2)).lower().decode('ascii'))
        except ValueError:
            pass
    return out


def without_pictures(t, data=None):
    """The text of a page (lower case) without the data of the pictures, fonts and films it shows, which is no hidden
    file. Not inside <script>, where any text can be data for the code, and not when the page's code reads such data back.
    `data` is the page's file, to tell a whole picture from something that only starts like one."""
    import html
    if ';base64,' not in t or rule_hit(_READ_BACK, t):
        return t
    # (code that names a download without making one saves what a link of the page has in it)
    saves = 'createobjecturl' not in t and present(re.compile(_SAVES_AS), t)
    whole = whole_pictures(data) if data is not None and (saves or any(x in t for x in _TO_BYTES)) else None

    def cut(m):
        if whole is not None and t[m.end('at'):m.end()] not in whole:
            return m.group(0)
        if m.group('attr') == 'href':           # a link that saves its "picture" under another kind of name
            _, there, tag = t[max(0, m.start() - 4000):m.start()].rpartition('<')
            tag += '" ' + t[m.end():m.end() + 4000].partition('>')[0]
            if not there or _SAVED_AS.search(' ' + html.unescape(tag)) or saves and re.match(r'a[\s/]', tag):
                return m.group(0)
        return m.group('at')
    out, i = [], 0
    while True:
        a = t.find('<script', i)
        out.append(_EMBEDDED.sub(cut, t[i:a if a >= 0 else len(t)]))
        if a < 0:
            return ''.join(out)
        i = t.find('</script', a)
        i = len(t) if i < 0 else i
        out.append(t[a:i])


# (the address with the key of the bot, not a link to one; "t" is in lower case)
_TO_A_CHAT = re.compile(r'api\.tele' r'gram\.org/bot(?:\d{6,12}:[\w-]{30,}|["\'`]\s{0,3}\+|\$\{)|disc' r'ord(?:app)?\.com/api/web' r'hooks/\d{15,}/')


def analyze_web(r, data, name, ctx=None, depth=0):
    t = get_text(data, 16 * MB)
    narrow = narrow_text(data, t, 16 * MB)
    import embedded
    own = embedded.without(without_pictures(t, data[:16 * MB]), data[:16 * MB], modules=False)
    analyze_script_text(r, own, ctx=ctx)
    if narrow:
        plain = without_pictures(narrow, data[:16 * MB])
        analyze_script_text(r, plain, ctx=ctx)
        own += '\n' + plain
        t += '\n' + narrow
    shown = shown_text(own) if SCRIPT_RULES[12][1] not in {x[1] for x in r['reasons']} else None
    if shown is not None and rule_hit(_PRESS_KEYS, shown):
        add(r, *SCRIPT_RULES[12][:2])           # the keys in bold or in boxes: <b>Win</b> + <b>R</b>
    pup_checks(r, t.encode('utf-8', 'replace'))
    if has_run(own, 50000, _NO_B64) and re.search(r'(createobjecturl|mssaveoropenblob|\.download\s*=|\bdownload\s*=)', t):
        add(r, 35, 'HTML smuggling: builds a file from hidden data and makes the browser save it')
    import webcode
    webcode.analyze(r, get_text(data, PAGE_FILES, True), name, ctx, depth)
    webcode.only_shown(r, own, shown)
    m = re.search(r'(?:href|src|url|location(?:\.href)?|window\.open)\s{0,5}[=(]\s{0,5}["\']?\s{0,5}'
                  r'(ms-msdt|search-ms|ms-officecmd|ms-search|ms-appinstaller)\s{0,3}:', t)
    if m:
        add(r, 30, f'web page opens a Windows tool through a "{m.group(1)}:" link - used to run or disguise malware')
    else:
        for m in itertools.islice(_PAGE_LINK.finditer(t), 200):
            if (found := tool_link(m[1].replace('&amp;', '&'))) and found[1]:
                add(r, 20, f'web page opens a Windows tool through a "{found[0]}:" link with a file on another computer, which '
                           f'can send your Windows sign-in there')
                break
    # (also with the name of a namespace before it, and what starts with an animation: both run like the plain ones)
    if ext_of(name) == 'svg' and re.search(r'<(?:[\w.-]{1,40}:)?script|on(?:load|begin)\s*=|javascript:', _EMPTY_SCRIPT.sub('', t)):
        add(r, 20, 'picture (.svg) that contains script code')
    # (not to a server on this very PC, as on the page of somebody who is writing one; the address has to end there, so not with an @ and another name behind it)
    if '<input' in t and re.search(r'type\s*=\s*["\']?password', t) and re.search(r'action\s*=\s*(["\'])https?:(?!//(?:localhost|127\.0\.0\.1)(?::\d{1,5})?(?:[/?#]|\1))', t):
        add(r, 20, 'local web page with a password form that sends to a website (phishing)')
    if '<input' in t and re.search(r'type\s*=\s*["\']?password', t) and _TO_A_CHAT.search(t):
        add(r, 45, 'page that asks for a password and sends it to somebody\'s chat (phishing)')
    import loginpage
    have = {x[1] for x in r['reasons']}
    for n, why in loginpage.signs(name, get_text(data, 4 * MB, True)):
        if why not in have:
            add(r, n, why)
    for u in re.findall(r'(?:http-equiv=["\']refresh["\'][^>]{0,300}url=|window\.location(?:\.href)?\s{0,20}=\s{0,20}["\'])(https?://[^"\'>\s]{1,2000})', t)[:5]:
        judge_url(r, u, 'redirects to', True)


_PDF_TOKEN = re.compile(rb'<<|>>|[\[\](]|<[0-9A-Fa-f\s]{0,4000}>|/[^\s\x00/<>\[\](){}%]*|%[^\r\n]{0,2000}')
_PDF_IN_STRING = re.compile(rb'\\[\x00-\xff]|[()]')
_PDF_SPACE = re.compile(rb'[\s\x00]{0,1000}')
_PDF_REF = re.compile(rb'(\d{1,10})\s{1,10}\d{1,5}\s{1,10}R(?![A-Za-z])')
_PDF_OBJ_WORD = re.compile(rb'(?<=[\s\x00])obj[\s\x00]{0,1000}')
_PDF_COMMENT = re.compile(rb'%[^\r\n]*[\r\n]')
_PDF_DICT_AT = re.compile(rb'obj(?:[\s\x00]|%[^\r\n]{0,300}[\r\n]){0,300}<<')
_PDF_VALUE_AT = re.compile(rb'(?:[\s\x00]|%[^\r\n]{0,300}[\r\n]){0,300}')
_PDF_STREAM_AT = re.compile(rb'(?:[\s\x00]|%[^\r\n]{0,300}[\r\n]){0,300}stream(?:[ \t\x00]{0,100}(?:\r\n|\n|\r))?')
_PDF_PAIR = re.compile(rb'[ \t\r\n\x0c]{0,1000}\d{1,10}[ \t\r\n\x0c]{1,1000}\d')      # how every object stream begins
_PDF_VIEW = re.compile(rb'\[\s{0,20}(?:\d{1,10}\s{1,10}\d{1,5}\s{1,10}R|\d{1,10})\s{0,20}/(?:Fit[A-Z]{0,2}|XYZ)(?![A-Za-z])')
_PDF_ACTION = re.compile(rb'[\s\x00]{0,20}/([A-Za-z]{1,20})(?![A-Za-z0-9#])')
_PDF_DOC_SCRIPT = re.compile(rb'/JavaScript\s{0,20}(?:<<|\d{1,10}\s{1,10}\d{1,5}\s{1,10}R)')
# what sets off a script of one form field: typing, formatting, checking, calculating, clicking and leaving it
_PDF_FIELD_KEYS = {b'/K', b'/F', b'/V', b'/C', b'/X', b'/D', b'/U', b'/Fo', b'/Bl'}


def _pdf_keys(b, i):
    """The keys of the PDF dictionary that starts at b[i], each with the places where its values start. None when there
    is no dictionary, or it is damaged or longer than 100 KB."""
    d = _pdf_dictionary(b, i)
    return d[0] if d else None


def _pdf_dictionary(b, i, size=100 * KB):
    """(keys, text, end) of the PDF dictionary that starts at b[i], or None. text is what it says without comments,
    strings and the /Filter and /First of dictionaries inside it, so that a search cannot stumble over those."""
    if b[i:i + 2] != b'<<':
        return None
    keys, open_, want, pos, end, text = {}, [], True, i, min(len(b), i + size), []
    while True:
        m = _PDF_TOKEN.search(b, pos, end)
        if not m:
            return None
        t = m.group()
        if len(open_) == 1 and b[pos:m.start()].strip(b' \t\r\n\x0c\x00'):
            want = True                                     # a number, a reference or "true" was the value
        text.append(b[pos:m.start()].replace(b'\x00', b' '))
        pos = m.end()
        if t[:1] == b'%':
            text.append(b' ')
            continue
        name = _pdf_name(t)
        text.append(b'()' if t == b'(' else b'/-' if name in (b'/Filter', b'/First') and open_.count(b'>>') > 1 else name)
        if t[:1] == b'/' and len(open_) == 1:
            if want:
                keys.setdefault(name, []).append(pos)
            want = not want
            continue
        if t in (b'>>', b']'):
            if not open_ or open_.pop() != t:
                return None
            if not open_:
                return keys, b''.join(text), pos
            continue
        if len(open_) == 1:
            want = True                                     # a string, a list or a dictionary is the value
        if t == b'<<':
            open_.append(b'>>')
        elif t == b'[':
            open_.append(b']')
        elif t == b'(':
            deep = 1
            while deep:
                m = _PDF_IN_STRING.search(b, pos, end)
                if not m:
                    return None
                deep += {b'(': 1, b')': -1}.get(m.group(), 0)
                pos = m.end()


def _pdf_headers(b, stop=float('inf')):
    """(object number, where the object starts) for every "9 0 obj" in b. The parts may be divided by any white space,
    zero characters and comments. The number is None where a header cannot be told, or when there are too many
    to follow (stop: the time to give up)."""
    for k, m in enumerate(_PDF_OBJ_WORD.finditer(b)):
        at, found = m.start(), set()
        if k >= 300_000 or not k % 1000 and time.time() > stop:
            yield None, at
            return
        back = b[max(0, at - 40):at].replace(b'\x00', b' ')
        if b'%' in back or len(back.split()) < 3:
            back = b[max(0, at - 600):at].replace(b'\x00', b' ')
        line = back.rstrip()                            # does a comment end right in front of "obj"?
        comment = b'%' in line and b'%' in line.splitlines()[-1] and back[len(line):].strip(b' \t') != b''
        for text in (back, _PDF_COMMENT.sub(b' ', back)) if b'%' in back else (back,):
            w = text.split()
            n = re.search(rb'(?<!\d)\d{1,10}$', w[-2]) if len(w) > 1 and w[-1].isdigit() else None
            if n and (len(w) > 2 or at < 600):
                found.add(int(n.group()))
            elif not w or w[-1].isdigit() or comment and text is not back:
                found.add(None)
        for n in found:
            yield n, m.end()


def _pdf_on_opening(b, packed, ctx=None):
    """(a script may start, a web address may open) without a click, for a PDF's text and the objects its object streams
    hold. A page to start at, and the scripts of a form's fields (a number format, a sum), are neither. What cannot be
    followed counts as if it could be either."""
    script, link, near, places, stop = False, False, b'/URI' in b[:200000], {}, time.time() + 5

    def late():
        return time.time() >= stop or out_of_time(ctx)

    def targets(at):
        at = _PDF_SPACE.match(b, at).end()
        m = _PDF_REF.match(b, at)
        if not m:
            return [(b, at)]
        if not places:
            for n, p in _pdf_headers(b, stop):
                if n is None:
                    packed[None] = []
                    break
                places.setdefault(n, []).append((b, p))
            places.setdefault(None, [])
        n = int(m.group(1))
        return [] if None in packed else places.get(n, []) + packed.get(n, [])

    def on_a_page(at):
        # /C is "calculate" for a field and "closed" for a page: the dictionary that /AA belongs to says which it is
        i = at
        for _ in range(30):
            i = b.rfind(b'<<', max(0, at - 20000), i)
            keys = _pdf_keys(b, i) if i >= 0 else None
            if i < 0 or keys and at in keys.get(b'/AA', ()):
                return not keys or b'/MediaBox' in keys or b'/Resources' in keys or any(
                    not re.match(rb'\s{0,20}/(?!Page(?![A-Za-z]))', b[p:p + 40]) for p in keys.get(b'/Type', ()))
        return True

    for m in re.finditer(rb'/OpenAction(?![A-Za-z])', b):
        found = targets(m.end()) if not late() else []
        for buf, p in found:
            if late():                                      # the same number can be there thousands of times
                script, link = True, link or near
                break
            if _PDF_VIEW.match(buf, p):
                continue
            keys, kind = _pdf_keys(buf, p), b''             # b'' = cannot be told
            if keys and b'/Next' not in keys and len(keys.get(b'/S', ())) == 1:
                m = _PDF_ACTION.match(buf, keys[b'/S'][0])
                kind = m.group(1) if m else b''
            link = link or kind == b'URI' or not kind and near
            script = script or kind not in (b'URI', b'GoTo', b'Named')
        if not found:
            script, link = True, link or near
        if script and link:
            break
    for m in re.finditer(rb'/AA(?=[\s<\[])', b):
        if script:
            break
        found = targets(m.end()) if not late() else []
        keys = [_pdf_keys(buf, p) if not late() else None for buf, p in found]
        script = not keys or any(k is None or not _PDF_FIELD_KEYS.issuperset(k) for k in keys) \
            or any(b'/C' in k for k in keys) and on_a_page(m.end())
    return script, link


_PDF_EF = re.compile(rb'/EF\s{0,20}<<([^<>]{0,500})>>')
_PDF_FILE_NAME = re.compile(rb'/U?F\s{0,20}(?:\(((?:\\.|[^\\()]){1,400})\)|<([0-9A-Fa-f\s]{2,1600})>)', re.S)


def pdf_files(r, b, text, ctx, depth):
    """The files attached to a PDF: a reader opens an attached document from the page that asks for it. b: the PDF, text:
    the same with the objects of its packed parts."""
    if b'/EF' not in text and b'/EmbeddedFile' not in text:
        return
    wanted, stop = {}, time.time() + 5

    def title(x):
        digits = re.sub(rb'\s', b'', x[2] or b'')
        raw = bytes.fromhex(digits[:len(digits) & ~1].decode()) if x[2] else re.sub(rb'\\(.)', rb'\1', x[1], flags=re.S)
        name = raw[2:].decode('utf-16-be', 'replace') if raw[:2] == b'\xfe\xff' else raw.decode('utf-8', 'replace')
        return re.sub(r'[\x00-\x1f!]', '', name.replace('\\', '/').rsplit('/', 1)[-1])[:200]
    for k, m in enumerate(_PDF_EF.finditer(text)):
        if k >= 2000:
            break
        lo = max(0, m.start() - 600)
        near = list(_PDF_FILE_NAME.finditer(text, lo, m.end() + 600))
        name = title(min(near, key=lambda x: max(m.start() - x.end(), x.start() - m.end(), 0))) if near else ''
        for x in _PDF_REF.finditer(m[1]):
            wanted.setdefault(int(x[1]), name)
    # (for a file whose name is written in an unusual way: the names of files that are in there, in their order)
    others = [n for n in map(title, itertools.islice(_PDF_FILE_NAME.finditer(text), 200)) if ext_of(n) in INTERESTING_EXT]
    todo, seen = [], set()
    for n, at in _pdf_headers(b, stop):
        if n not in wanted and b'/EmbeddedFile' not in _pdf_name(b[at:at + 600]):
            continue
        d = _pdf_dictionary(b, at, 6 * KB)
        s = _PDF_STREAM_AT.match(b, d[2]) if d else None
        if not s or s.end() in seen or n not in wanted and not re.search(rb'/Type\s{0,20}/EmbeddedFile', d[1]):
            continue
        seen.add(s.end())
        size = re.search(rb'/Length\s{1,20}(\d{1,9})(?!\d|\s{1,20}\d)', d[1])
        e = s.end() + int(size[1]) if size else 0
        if not e or not re.match(rb'[\s\x00]{0,20}endstream', b[e:e + 30]):
            e = b.find(b'endstream', s.end())
        todo.append((wanted.get(n) or (others[min(len(todo), len(others) - 1)] if others else f'attachment {len(todo) + 1}'),
                     lambda lo=s.end(), hi=e if e > 0 else len(b), head=d[1]: _pdf_unpack(b[lo:hi], head, 64 * MB)))
    if not todo:
        return
    if b'/Encrypt' in text:
        _incomplete(r, 'this PDF is encrypted, so the files attached to it could not be checked')
    elif depth > MAX_NEST:
        _incomplete(r, 'nested too deep, so the attached files were not checked')
    else:
        check_attached(r, todo, ctx or new_ctx(), depth)


_PDF_BODY = re.compile(rb'stream\r?\n')
_PDF_NUMBER = re.compile(rb'(\d{1,10})[\s\x00]{1,20}\d{1,5}[\s\x00]{1,20}obj')
_PDF_OBJ_IN = re.compile(rb'obj[\s\x00<\[(%/\d]')


def _pdf_short(data, cap, ctx=None):
    """A PDF without the contents of its pictures, pages and fonts, which are nearly all of it and start nothing: (its pieces,
    {object number: [(which piece, start, end) of what was left out]}, was all of it gone through). Kept are the parts that hold
    objects or attached files, those whose header cannot be told, and any with another object inside: a reader goes by the list of
    places at the end, which may point into the middle of a picture."""
    out, left, have, at, look, k = [], {}, 0, 0, 0, 0       # at: as far as `out` goes. look: where to look on
    while at < len(data) and have < cap:
        k += 1
        if not k % 200 and out_of_time(ctx):
            break
        m = _PDF_BODY.search(data, look)
        if m and bytes(data[max(0, m.start() - 3):m.start()]) == b'end':
            look = m.end()
            continue
        end = data.find(b'endstream', m.end()) if m else -1
        stop, numbers = end if end >= 0 else len(data), ()
        if end >= 0 and end - m.end() >= 4096 and m.start() - at < 64 * KB:
            head = _pdf_name(bytes(data[at:m.start()]))
            if b'ObjStm' not in head and b'EmbeddedFile' not in head and not any(
                    data[x.start() - 1] in b'\0\t\n\x0c\r %' for x in _PDF_OBJ_IN.finditer(data, m.end(), end)):
                # (every number in front of it: one of them may stand in a string, to look like the header)
                numbers = {int(x[1]) for x in _PDF_NUMBER.finditer(head)}
        if numbers:
            stop = m.end()
        out.append(bytes(data[at:min(stop, at + cap - have)]))
        have += len(out[-1])
        at += len(out[-1])
        if at < stop:
            break
        if numbers:
            for n in numbers:
                left.setdefault(n, []).append((len(out), m.end(), end))
            out.append(b'')
            at = end
        look = at + 9
    return out, left, at >= len(data)


def _pdf_wanted(data, out, left, text, most):
    """Puts back what was left out of a PDF and turns out to be an attached file. Returns whether there was room for all."""
    whole = True
    for m in itertools.islice(_PDF_EF.finditer(text), 2000):
        for x in _PDF_REF.finditer(m[1]):
            for i, start, end in left.pop(int(x[1]), ()):
                if out[i]:
                    continue
                if end - start > most:
                    whole = False
                    continue
                most -= end - start
                out[i] = bytes(data[start:end])
    return whole


def analyze_pdf(r, data, ctx=None, depth=0):
    """Returns whether all of it was gone through."""
    cap = 16 * MB
    out, left, whole = _pdf_short(data, cap, ctx)       # (a small one too: in megabytes of packed bytes any short word turns up by chance)
    if not whole and len(data) <= cap:
        out, left, whole = [bytes(data)], {}, True
    b = b''.join(out)
    packed = {}
    more, unread = pdf_object_streams(b, cap, report=True, objects=packed, ctx=ctx)
    if left and b'/EF' in (text := _pdf_name(b + more)):
        whole = _pdf_wanted(data, out, left, text, 64 * MB) and whole
        b = b''.join(out)
    encrypted = bool(re.search(rb'/Encrypt\s+\d+\s+\d+\s+R|/Encrypt\s*<<', b)) and b'/ObjStm' in b
    if encrypted:
        incomplete(r, 'password-protected PDF whose objects are stored encrypted, so what it does when opened could '
                      'not be checked')
    elif unread:
        incomplete(r, f'{unread:,} packed part{"s" if unread != 1 else ""} of this PDF {"were" if unread != 1 else "was"} '
                      'not wholly read (damaged, or more than Ellis reads in one PDF)')
    if unread:
        packed[None] = []       # a newer copy of any object may be in there
    plain = b
    b += more
    if b'#' in b:               # a name may spell any of its letters as #xx: /J#61vaScript is /JavaScript
        b = re.sub(rb'#([0-9a-fA-F]{2})', lambda m: bytes([int(m.group(1), 16)]), b)
    js = len(re.findall(rb'/JavaScript(?![A-Za-z])|/JS(?=[\s(<\[])', b))
    auto, link = _pdf_on_opening(b, packed, ctx)
    if js and auto:
        add(r, 20, 'PDF runs JavaScript automatically when opened')
    elif _PDF_DOC_SCRIPT.search(b):             # ordinary forms have these as well, so no more points than for any script
        add(r, 8, 'PDF contains JavaScript that can run when it is opened')
    elif js:
        add(r, 8, 'PDF contains JavaScript')
    if b'/Launch' in b:
        add(r, 25, 'PDF can launch programs (/Launch)')
        if officeways.launched(b):
            add(r, 25, officeways.FAR_START)
    if b'/EmbeddedFile' in b and re.search(rb'\.(exe|scr|js|vbs|hta|bat|cmd|lnk|dll)\)', b, re.I):
        add(r, 25, 'PDF has an embedded program or script file')
    if link:
        add(r, 4, 'PDF opens a web link automatically')
    pdf_files(r, plain, b, ctx, depth)
    return whole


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


def _pdf_unpack(raw, head, cap, late=lambda: False, short=None):
    """The stream's bytes with the filters its dictionary names undone, in order. Raises if one cannot be undone or told
    (/Filter 7 0 R names another object), if there are more than 8 (real files name one or two, and each can take a
    second) or if late() says the time is up. short: a list that gets the filters whose data did not reach its end."""
    import zlib
    short = [] if short is None else short
    value = re.findall(rb'/Filter(?![A-Za-z0-9])\s*(null(?![A-Za-z])|\[[^\]]*\]|/[A-Za-z0-9]+)?', head)
    if len(value) > 1 or value == [b'']:
        raise ValueError('a filter that cannot be told')
    value = value[0] if value and value[0] != b'null' else b''
    names = [x.decode() for x in _PDF_FILTER.findall(value)]
    if value and (not names or _PDF_FILTER.sub(b'', value).strip(b'[] \t\r\n\x0c\x00')):
        raise ValueError('a filter Ellis does not know')
    if re.search(rb'/Predictor\s+(?!1\b)\d', head):
        raise ValueError('a predictor')
    if len(names) > 8:
        raise ValueError('too many filters')
    d = raw
    for nm in names:
        if late():
            raise ValueError('out of time')
        if nm in ('FlateDecode', 'Fl'):
            z, packed = zlib.decompressobj(), d
            d = z.decompress(packed, cap)
            if not z.eof and len(d) < cap:
                z = zlib.decompressobj(-15)             # only the checksum at the end may be missing
                z.decompress(packed[2:], cap)
                short += [] if z.eof else [nm]
        elif nm in ('ASCIIHexDecode', 'AHx'):
            short += [] if b'>' in d else [nm]
            h = re.sub(rb'[^0-9A-Fa-f]', b'', d.split(b'>')[0])
            d = bytes.fromhex((h + b'0' * (len(h) % 2)).decode())
        elif nm in ('ASCII85Decode', 'A85'):
            short += [] if b'~' in d else [nm]
            d = _pdf_a85(d)
        elif nm in ('LZWDecode', 'LZW'):
            d = _pdf_lzw(d, cap)
        elif nm in ('RunLengthDecode', 'RL'):
            d = _pdf_runlength(d, cap)
        else:
            raise ValueError('a filter Ellis does not undo')
        short += [nm] if len(d) >= cap else []
    return d[:cap]


def _pdf_name(b):
    """A name may spell any of its letters as #xx: /Obj#53tm is /ObjStm."""
    return re.sub(rb'#([0-9a-fA-F]{2})', lambda m: bytes([int(m.group(1), 16)]), b) if b'#' in b else b


_OBJSTM = re.compile(rb'/' + b''.join(b'(?:%c|#%02x)' % (c, c) for c in b'ObjStm') + rb'(?![A-Za-z])', re.I)


def _pdf_packed(d, head, objects, listed=0):
    """Notes where each object of an unpacked object stream starts: the stream begins with pairs of number and place.
    objects gets the key None when that cannot be told, so nobody takes "not in the list" for "not in the file".
    listed: how many the streams before it named, the same object again and again included. Returns that with its own."""
    m = re.search(rb'/First\s{1,20}(\d{1,9})(?!\d|\s{1,20}\d)', head)
    first = int(m.group(1)) if m else 0
    nums = d[:min(first, 4 * MB)].split()
    if not m or first > 4 * MB or len(nums) % 2 or len(nums) + listed > 200_000 \
            or not all(x.isdigit() and len(x) < 11 for x in nums):
        objects[None] = []
        return listed
    for n, at in zip(nums[::2], nums[1::2]):
        objects.setdefault(int(n), []).append((d, _PDF_SPACE.match(d, min(first + int(at), len(d))).end()))
    return listed + len(nums) // 2


def _pdf_stream_dict(b, at, seen):
    """(its text, where its data starts) for the dictionary that says /Type /ObjStm with the /ObjStm at b[at], or None.
    Read as a dictionary, not searched for words: "obj" and "stream" can also be in a comment or a string. Of several
    that fit, one begins inside a string of the other, so the longest counts. seen: what was read before."""
    best = None
    for o in reversed(list(_PDF_DICT_AT.finditer(b, max(0, at - 2000), at))[-100:]):
        i = o.end() - 2
        if i not in seen:
            d = _pdf_dictionary(b, i, 6 * KB)
            s = _PDF_STREAM_AT.match(b, d[2]) if d else None
            seen[i] = ([_PDF_VALUE_AT.match(b, p).end() for p in d[0].get(b'/Type', ())], d[1], s.end()) if s else None
        if seen[i] and at in seen[i][0]:
            best = seen[i][1:]
    return best


def pdf_object_streams(b, limit=8 * MB, report=False, objects=None, ctx=None):
    """The unpacked text of a PDF's compressed object streams (/ObjStm), where newer PDFs keep most of their objects -
    including the ones that say "run this script when opened". At most 3,000 streams and `limit` in all.
    Flate, ASCII hex, ASCII 85, LZW and run-length packing are undone, also one after another.
    report=True: returns (text, how many object streams were not, or not wholly, unpacked).
    objects: a dictionary that gets {object number: [(unpacked stream, where the object starts in it)]}."""
    out, total, unread, listed, done, seen, stop = [], 0, 0, 0, set(), {}, time.time() + 30

    def late():
        return time.time() > stop or ctx is not None and bool(ctx_expired(ctx))
    for m in _OBJSTM.finditer(b):
        if _pdf_name(m.group(0)) != b'/ObjStm':     # the pattern ignores case for the sake of the hex digits
            continue
        if len(done) >= 3000 or unread >= 3000 or total >= limit or late():
            unread += 1
            continue
        whole, short = _pdf_stream_dict(b, m.start(), seen), []
        if whole:
            head, s = whole
        else:                                       # damaged or unusual: a guess at it, which never counts as read
            s = b.find(b'stream', m.end(), m.end() + 4000)
            back = b.rfind(b'obj', max(0, m.start() - 2000), m.start())
            if s < 0 or back < 0:
                unread += 1
                continue
            head = _pdf_name(b[back:s])
            s += 6
            s += 2 if b[s:s + 2] == b'\r\n' else 1 if b[s:s + 1] in (b'\n', b'\r') else 0
        if s in done:
            continue
        done.add(s)
        size = re.search(rb'/Length\s{1,20}(\d{1,9})(?!\d|\s{1,20}\d)', head)
        e = s + int(size.group(1)) if size else 0
        if not e or not re.match(rb'[\s\x00]{0,20}endstream', b[e:e + 30]):
            e = b.find(b'endstream', s, s + 4 * MB)
        try:
            cap = limit - total
            d = _pdf_unpack(b[s:e if e > 0 else s + 4 * MB], head, cap, late, short)
        except Exception:
            unread += 1
            continue
        if objects is not None:
            listed = _pdf_packed(d, head, objects, listed)
        out.append(d)
        total += len(d)
        # cut there, so the rest was not read, or it does not begin with a list of objects, so it was not unpacked right
        plain = d.lstrip(b' \t\r\n\x0c\x00')
        unread += bool(not whole or short or len(d) >= cap or plain and not _PDF_PAIR.match(d)
                       and (b'/First' in head or plain[:2] != b'<<'))
    text = b'\n' + b'\n'.join(out) if out else b''
    return (text, unread) if report else text


_DATA_SOURCE = re.compile(r'(?:^|[;>])\s{0,9}(?:data source|server|address|addr|network address)\s{0,9}=\s{0,9}"?(?:tcp:|np:)?([^;,"\\\s<]{1,255})', re.M)
# \\server\ or file://server/ - but //server/ alone is a web address in the playlists of streams, and file:///folder/ is on this PC
_LIST_SHARE = re.compile(r'(?<![\w.:)/\\])(?:file:(?:/{4,5}|/{2}|/{0,3}\\\\)|\\\\)([\w.@-]{3,255})(?=[\\/])')
_RUNS_BY_DDE = re.compile(r'=\s*(?:cmd|msexcel|powershell)\s*\|')


def analyze_launcher_file(r, data, ext, ctx=None):
    """Small text files that make a Windows tool do something when double-clicked."""
    t = get_text(data, 4 * MB)
    t += '\n' + narrow_text(data, t, 4 * MB)
    if len(data) > 4 * MB and r['kind'] in ('other', 'web'):
        import oddfiles
        if ext not in oddfiles.EXTS:                    # (those say it themselves)
            cut_short(r, 'only the first 4 MB of this file was read')
    if ext == 'msc':
        r['details']['type'] = 'management console file'
        if re.search(r'apds\.dll|transformnode|activexobject|wscript\.shell|javascript:\s{0,5}eval|<script', t):
            add(r, 35, 'management console file (.msc) that carries script: it opens like a settings window but '
                       'runs code')
        # the general script rules are not run here: Windows' own console files trip them by chance
    elif ext == 'rdp':
        r['details']['type'] = 'remote desktop connection file'
        m = re.search(r'^[^\S\n]*drivestoredirect:s:(\S.*)$', t, re.M)       # \s would run over blank lines: hours
        if m and 'signature:s:' not in t:
            add(r, 15, 'remote desktop file that shares this PC\'s drives with the computer it connects to, and is '
                       'not signed - sent by email, a way to copy files off your PC')
        if m and re.search(r'^[^\S\n]*(remoteapplicationprogram|alternate shell):s:\S', t, re.M):
            add(r, 8, 'remote desktop file that also starts a program on connecting')
    elif ext == 'iqy':
        if re.search(r'https?://', t):
            add(r, 12, 'Excel web query: makes Excel fetch content from a website into a spreadsheet')
    elif ext == 'slk':
        if re.search(r'eexec\s*\(', t) or _RUNS_BY_DDE.search(t):
            add(r, 30, 'spreadsheet (.slk) that tells Excel to run a command')
        analyze_script_text(r, t, ctx=ctx)
    elif ext in ('application', 'appref-ms', 'jnlp', 'xbap'):
        if re.search(r'https?://', t):
            add(r, 10, 'installs or starts a program from a website when opened')
    elif ext == 'theme':
        if re.search(r'=\s*\\\\[^\\\s]{1,255}\\', t):
            add(r, 20, 'theme file that loads a file from a network share, which can send your Windows sign-in to '
                       'that computer')
    elif ext == 'udl':
        m = _DATA_SOURCE.search(t)
        if m and '.' in m[1].strip('.') and not private_ip(m[1]) and not m[1].endswith(('.local', '.localhost', '.lan', '.internal')):
            add(r, 20, f'opens a sign-in window of Windows for a database at "{m[1][:60]}": the name and password typed there go to that computer')
    elif ext in PLAYLIST:
        if any(far_address('//' + m[1]) for m in itertools.islice(_LIST_SHARE.finditer(t), 20000)):
            add(r, 20, 'playlist that loads a file from a share of another computer, which can send your Windows sign-in to it')
    elif ext in ('oqy', 'dqy', 'rqy', 'odc'):
        if _RUNS_BY_DDE.search(t):
            add(r, 30, 'database query for Excel that tells it to run a command')
        m = _DATA_SOURCE.search(t)
        if m and far_address('//' + m[1]) or ext != 'odc' and re.search(r'https?://', t):
            add(r, 12, 'database query: makes Excel fetch content from another computer into a spreadsheet')
    elif ext in ('wcx', 'osdx'):
        m = re.search(r'https?://[^\s"\'<>]{1,2000}', re.sub(r'\bxmlns(?::\w{1,30})?\s{0,5}=\s{0,5}(?:"[^"]{0,300}"|\'[^\']{0,300}\')', '', t))
        if m:
            add(r, 15, 'adds programs of another computer to the start menu when opened' if ext == 'wcx' else 'adds a search in a website to Explorer, which then shows files from there')
            judge_url(r, m[0], 'connects to', False)
    elif ext == 'diagcab':
        add(r, 8, 'troubleshooting pack: runs its own scripts when opened')


# (or, when the first 4 KB are stored as they are, no flag byte before the first letter)
_VBA_START = re.compile(rb'\x01[\x00-\xff](?:[\x30-\x3f\xb0-\xbf]\x00|[\x30-\x3f])[Aa]ttribut')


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


def vba_listed(b, limit=300):
    """The macro source found by the project's own list of modules (its "dir" stream, MS-OVBA 2.3.4.2), which says in which
    stream each module is and where its source begins: Office goes by that and not by how the source begins."""
    at, places, out = [], set(), []
    for d in ole_big_streams(b, 20, name='dir'):
        d, i, name = vba_decompress(d, 0), 0, ''
        while i + 6 <= len(d) and len(places) < limit:
            kind, size = struct.unpack_from('<HI', d, i)
            if kind == 9:                                           # (the one record whose size is not that of what follows)
                size = 6
            v, i = d[i + 6:i + 6 + size], i + 6 + size
            if kind == 0x32:                                        # the name of the stream, and then where in it
                name = v.decode('utf-16-le', 'replace').lower()
            elif kind == 0x31 and size == 4 and name:
                places.add((name, struct.unpack('<I', v.ljust(4, b'\0'))[0]))
    if places:
        names = {n for n, _ in places}
        got = ole_big_streams(b, limit, small=True, want=lambda n, head: n.lower() in names, at=at)
        for x, entry in zip(got, at[1:]):
            e = at[0][entry * 128:entry * 128 + 66]
            called = e[:max(0, struct.unpack_from('<H', e, 64)[0] - 2)].decode('utf-16-le', 'replace').lower()
            out += [vba_decompress(x, o) for n, o in places if n == called and x[o:o + 1] == b'\x01']
    return [x for x in out if x]


def vba_source(b, limit=16 * MB):
    """vba_text in lower case."""
    return vba_text(b, limit).lower()


def vba_text(b, limit=16 * MB):
    """All macro source found in an Office file's bytes. Every VBA module begins "Attribute VB_Name",
    which gives each compressed module a recognisable first few bytes."""
    out, total = [], 0
    for n, m in enumerate(_VBA_START.finditer(b)):
        if n >= 300 or total >= limit:
            break
        s = vba_decompress(b, m.start(), min(4 * MB, limit - total))
        out.append(s)
        total += len(s)
    for s in vba_listed(b):
        if total < limit:
            out.append(s)
            total += len(s)
    return b'\n'.join(dict.fromkeys(out)).decode('latin1')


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


# "environment" and "Shelley" are words in a letter or a comment, not something a macro calls
_MACRO_ACTS = [(w, re.compile(rx)) for w, rx in (
    ('shell', rb'(?<!sea)(?<!egg)(?<!nut)shell(?!(?:e?y|fish|ac)\b)'), ('createobject', rb'createobject'),
    ('urldownloadtofile', rb'urldownloadtofile'), ('powershell', rb'powershell'), ('wscript', rb'wscript'),
    ('xmlhttp', rb'xmlhttp'), ('adodb.stream', rb'adodb\.stream'), ('callbyname', rb'callbyname'),
    ('environ', rb'environ(?!ment)'))]
_MACRO_LATE = (b'autoclose', b'autoexit', b'autonew', b'document_close', b'document_new', b'workbook_beforeclose')


# The old Equation Editor (taken out of Office in 2018, since it could not be repaired): its class, and the beginning of an
# equation up to the first font. Windows allows a font name 31 letters; a longer one is there to overrun the editor's memory.
_EQUATION = bytes.fromhex('02ce020000000000c000000000000046')
_LONG_FONT = re.compile(rb'[\x01-\x03].{4}(?:[\x0a-\x0e]|\x01|\x00(?=[\x01\x08\x0a-\x0e])){0,8}\x08.{2}[^\0]{33}', re.S)
_WEB_LINK = re.compile(re.escape(bytes.fromhex('e0c9ea79f9bace118c8200aa004ba90b')) + rb'.{4}((?:[\x20-\x7e]\0){6,2000})', re.S)
WEB_OBJECT = 'document holds an object that it loads from the internet'
EQUATION_TRAP = 'document holds an equation that is made to take over the old Equation Editor of Office'


def far_address(u):
    """Does this address lie on another computer outside the own network?"""
    u = re.sub(r'^(?:(?:mhtml|script|scriptlet|url|x-usc):\s{0,20}){1,20}', '', u.strip().lower().replace('\\', '/'))
    m = re.match(r'(?:(?:https?|ftp|file):)?//+([^/:?#]{1,255})', u)
    host = m[1].split('@')[0] if m and not u.startswith('http') else m[1].rsplit('@', 1)[-1] if m else ''
    return bool('.' in host.strip('.') and not private_ip(host) and not host.endswith(('.local', '.localhost', '.lan', '.internal')))


def ole_objects(r, b, name=''):
    """Objects in an Office document (or one that is itself such an object) that Office opens with another program or from
    somewhere else: an equation for the old Equation Editor, and a link to a web address."""
    at, equation = [], 'equation' in name.lower()
    parts = ole_big_streams(b, 200, small=True, at=at, want=lambda n, head: n.lower() in ('equation native', '\x01ole10native', '\x01ole'))
    if not at:
        return
    names = [at[0][k * 128:k * 128 + 64].decode('utf-16-le', 'replace').split('\0')[0].lower() for k in at[1:]]
    equation = equation or any(at[0][k + 80:k + 96] == _EQUATION for k in range(0, len(at[0]) - 127, 128))
    for n, x in zip(names, parts):
        if n == 'equation native' and _LONG_FONT.match(x, 28) or n == '\x01ole10native' and equation and 'equation native' not in names:
            add(r, 60, EQUATION_TRAP)
        elif n == '\x01ole':
            for m in _WEB_LINK.finditer(x):
                u = m[1].decode('utf-16-le')
                if far_address(u):
                    add(r, 30, WEB_OBJECT)
                    judge_url(r, u[:2000], 'loads an object from', False)


def macro_signs(r, src):
    import macrocode
    src, whole = macrocode.core(src)
    if not whole:
        incomplete(r, 'the macros in this file are too long, so not all of them were checked')
    for pts, why in macrocode.signs(src):
        if why not in [x[1] for x in r['reasons']]:
            add(r, pts, why)


def analyze_ole(r, data, name, ctx=None):
    ext = ext_of(name)
    b = bytes(data[:32 * MB if ext in ('msi', 'msp', 'mst') else OLE_READ])
    # (parts that lie scattered over the file: once more, in one piece, or nothing in them is found)
    missed = []
    b += b''.join(b'\0' * 64 + x for x in ole_big_streams(b, 4000, missed=missed, small=True, split=True))
    if missed and ext not in ('msi', 'msp', 'mst'):
        incomplete(r, 'some parts of this document could not be read: there are too many of them, or several share the same place')
    if ext in ('msi', 'msp', 'mst'):
        r['details']['type'] = 'changes to a Windows installer package' if ext == 'mst' else 'Windows installer package'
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
    ole_dde(r, b, ctx)
    ole_objects(r, bytes(data[:OLE_READ]), name)
    vba = u16_variant(b'_VBA_PROJECT') in b or b'_VBA_PROJECT' in b or u16_variant(b'VBA') in b
    if vba:
        add(r, 18, 'Office document with macros')
        as_is = vba_text(b)
        src = as_is.lower()
        # What a macro calls is looked for in its source and in the project's own list of names, which stays when the
        # source is blanked. Not in the rest of the document: "Shell" can be a word in a cell there. Only when one of
        # them cannot be read, or no macro is in the source, everything is searched.
        code, missed = src.encode('latin1'), []
        names = b'\n'.join(ole_big_streams(b, 64, missed=missed, name='_vba_project')).lower()
        if missed or not names or not re.search(rb'\b(?:sub|function|property)\b', code):
            names = b.lower()
        low = names + b'\n' + code
        if src:
            r['details']['macro code'] = f'{human(len(src))} read'
            analyze_script_text(r, src, 'macro: ', ctx)
            strong_signs(r, src, ctx)
            hidden_code(r, as_is, 'vbs', ctx)
            sent_by_a_script(r, 'vbs', [as_is])
            macro_signs(r, src)
        auto = [x for x in (b'autoopen', b'auto_open', b'document_open', b'workbook_open', b'autoexec', b'auto_close')
                if x in low and ext != 'mdb']       # (an Access program that starts by itself is an ordinary one)
        act = [w for w, rx in _MACRO_ACTS if rx.search(low)]
        if src and set(act) <= {'createobject', 'environ'} and all(x.encode() in code for x in act):
            import macrocode
            if macrocode.office_work(src):                    # (a list, a letter in Outlook, a database: everyday work)
                act = []
        if auto and act:
            add(r, 30, f'macro runs by itself when opened and can launch programs or download ({", ".join(act[:3])})')
        elif [x for x in act if x not in ('createobject', 'environ')]:      # many tidy up or note a user name on closing
            # ".AutoClose = True" is an ordinary property, so only a macro with that name counts, or the bare name in
            # the project's list when the source does not show it at all
            if any(re.search(rb'\b(?:sub|function)\s{1,20}' + x + rb'\b', code) or x in names and x not in code
                   for x in _MACRO_LATE):
                add(r, 30, 'macro runs by itself when the document is closed or a new one is made, and can launch '
                           f'programs or download ({", ".join(act[:3])})')
    if ext not in ('msi', 'msp', 'mst'):
        for v in ole_big_streams(b, 20, small=True, want=lambda n, head: n.lower() in ('workbook', 'book')):      # (Book: Excel 5 and 95)
            officeways.told(r, [x for x in [officeways.old_workbook(v)] if x], ctx)
    if b'Excel 4.0' in b or b'\x85\x00' in b[:4096] and b'Macro' in b:
        add(r, 10, 'may contain old Excel 4.0 (XLM) macros')
    if u16_variant(b'Ole10Native') in b and re.search(rb'\.(exe|scr|js|vbs|hta|bat|cmd|lnk)\x00', b, re.I):
        add(r, 25, 'document has an embedded program or script')


_DB_COMMAND = re.compile(r'(?:^|[\0-\x1f"=\u201c])[ \t]{0,20}((?:"?[a-z]:\\[^\0-\x1f"]{0,200}\\)?(?:cmd|powershell|pwsh|mshta|wscript|cscript|'
                         r'rundll32|regsvr32|certutil|bitsadmin|msiexec|schtasks|curl)(?:\.exe)?"?[ \t][^\0-\x1f]{8,8000})', re.I)


# (one of these names as it stands in a long value, with one or two bytes for each letter)
_DB_TOOL = re.compile('|'.join('\0?'.join(x) for x in ('cmd', 'powershell', 'pwsh', 'mshta', 'wscript', 'cscript', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin', 'msiexec', 'schtasks', 'curl')).encode(), re.I)


def _db_texts(v):
    """(What a long value says, with one and with two bytes for each letter, is that all?). Of a very long one only what stands around
    the names of these tools."""
    import jetfile
    if len(v) <= 64 * 1024:
        return (jetfile.text_of(v), v.decode('latin-1')), True
    out, at = [], 0
    while m := _DB_TOOL.search(v, at):
        if len(out) >= 600:
            return out, False
        near = v[max(0, m.start() - 800):m.end() + 17000]
        out += [near.decode('latin-1')] + [near[k:].decode('utf-16-le', 'replace') for k in (0, 1)]
        at = m.end() + 16400
    return out, True


def analyze_access(r, data, ctx, truncated=False):
    """An Access database: its macros (VBA), commands that its other macros or fields hold, and documents inside it."""
    import jetfile
    try:
        db = jetfile.Database(data, lambda: ctx_expired(ctx))
        whole = list(itertools.islice(db.project(), 51))
        if len(whole) > 50:
            incomplete(r, 'this Access database holds more macro projects than Ellis reads')
        code, names, objects, commands, total, many = [], [], 0, {}, 0, False
        for v in db.values():
            total += len(v)
            if v[:2] == b'\xcc\x61' and v[4:5] == b'\0' and len(v) >= 100:      # the list of names in the macro project
                names.append(v)
            if (at := v.find(jetfile.OLE, 0, 1024)) >= 0:
                if objects < 20:
                    analyze_ole(r, v[at:], 'a.doc', ctx)
                objects += 1
            elif s := vba_text(v):
                code.append(s)
            else:
                texts, all_of_it = _db_texts(v)
                many = many or not all_of_it
                for t in dict.fromkeys(texts):
                    for m in _DB_COMMAND.finditer(t):
                        if len(commands) >= 2000:
                            many = True
                            break
                        commands[m[1]] = 1
    except Exception:
        incomplete(r, 'this Access database could not be read, so its macros were not checked')
        return
    ctx['budget'] -= total
    for text in dict.fromkeys(db.notes):
        incomplete(r, text)
    if many:
        incomplete(r, 'this Access database holds more commands than Ellis reads')
    if objects > 20:
        incomplete(r, f'{objects - 20:,} more documents in this Access database were not looked at (limit of 20)')
    if truncated:
        incomplete(r, f'only the first {human(len(data))} of this Access database was read')
    for b in whole:
        analyze_ole(r, b, 'a.mdb', ctx)
    if code:
        as_is = '\n'.join(code)
        src = as_is.lower()
        add(r, 18, 'Office document with macros')
        r['details']['macro code'] = f'{human(len(src))} read'
        analyze_script_text(r, src, 'macro: ', ctx)
        strong_signs(r, src, ctx)
        hidden_code(r, as_is, 'vbs', ctx)
    elif names or whole and 'macro code' not in r['details'] and any(u16_variant(b'_VBA_PROJECT') in b for b in whole):
        incomplete(r, 'the macros of this Access database are only there in compiled form, which Ellis cannot read')
    for k, c in enumerate(commands):
        if not k % 50 and ctx_expired(ctx):
            incomplete(r, 'not every command in this Access database was checked (time limit)')
            break
        analyze_command(r, c)


# OneNote stores the name of an attached file as UTF-16 text that ends in a zero. ("Node.js" or "deploy.ps1" is an ordinary
# page title in the same form, so those count only close behind the mark of the property with an attached file's name.)
_ONE_NAME = re.compile(rb'\.\x00(?:' + b'|'.join(re.escape(u16_variant(x)) for x in (
    b'hta', b'bat', b'vbs', b'vbe', b'jse', b'wsf', b'exe', b'scr', b'lnk', b'chm')) + rb')\x00\x00', re.I)
_ONE_TITLE_NAME = re.compile(rb'\.\x00(?:' + b'|'.join(re.escape(u16_variant(x)) for x in (b'js', b'cmd', b'ps1', b'msi'))
                             + rb')\x00\x00', re.I)
_ONE_ATTACHED = b'\x9c\x1d\x00\x1c'


def analyze_onenote(r, data):
    b = bytes(data[:ONE_READ])
    if b'This program cannot be run' in b or re.search(rb'\.(hta|bat|cmd|vbs|vbe|js|wsf|exe|ps1|lnk|scr)\x00', b, re.I) \
            or _ONE_NAME.search(b) or _ONE_ATTACHED in b and any(
                b.rfind(_ONE_ATTACHED, max(0, m.start() - 1500), m.start()) >= 0 for m in _ONE_TITLE_NAME.finditer(b)):
        add(r, 35, 'OneNote file with an embedded program/script hidden behind a fake "click to view" button')


HELP_SECONDS = 12
_HELP_SHELL = re.compile(r'^\W{0,3}(?:[^\s"]{0,200}[\\/])?(?:cmd|power' r'shell|pwsh|mshta|[wc]script|rundll32|regsvr32|certutil|bitsadmin|curl|msiexec)(?:\.exe)?\b', re.I)


def help_pages(r, data, ctx, depth):
    """What the pages in a compiled help file start, and the programs packed in it (chmfile.py). Was all of it read?"""
    import chmfile
    # (what could not be read is said, without points: with those for the kind of file every large or damaged manual would be Medium)
    end, subs, seen = min(ctx['deadline'], time.time() + HELP_SECONDS), [], set()
    try:
        book = chmfile.Help(data)
        names = book.files()
    except ValueError:
        incomplete(r, 'the pages in this help file could not be read', 0)
        return False
    whole = not book.cut
    if book.cut:
        incomplete(r, 'not every page in this help file was checked (too many)', 0)
    for name in names:
        ext = ext_of(name)
        if ext not in chmfile.PAGES and ext not in DANGEROUS:
            continue
        if time.time() > end or ctx_expired(ctx):
            incomplete(r, 'not every page in this help file was checked (time limit)', 0)
            whole = False
            break
        try:
            raw = book.read(name)
        except ValueError:
            incomplete(r, 'some of the pages in this help file could not be read', 0)
            whole = False
            continue
        if raw[:2] == b'MZ' or ext not in chmfile.PAGES:
            if (same := hashlib.sha256(raw).digest()) in seen:
                continue
            seen.add(same)
            if len(subs) >= 400 or depth >= MAX_NEST:
                whole = False
                incomplete(r, 'not every program in this help file was checked (too many)', 0)
            else:
                ctx['budget'] -= len(raw)
                sub = new_result(r['path'] + '!' + name, len(raw))
                listed_hash(sub, raw)
                analyze_blob(sub, name, raw, ctx, depth + 1, size=len(raw))
                finalize(sub)
                subs.append(sub)
            continue
        text = get_text(raw, 8 * MB, True)
        runs, scripts = chmfile.starts(text) if ext in ('htm', 'html', 'xhtml', 'hta') else ([], [(ext, text)])
        for x in runs:
            one = new_result('')
            analyze_command(one, x)
            finalize(one)
            if one['score'] >= 45:
                add(r, min(one['score'], 60), 'help file with a page that runs a harmful command: ' + max(one['reasons'], key=lambda y: y[0])[1][:120])
            elif _HELP_SHELL.match(x):
                add(r, 33, 'help file with a page that starts a command window or a script')
        for kind, code in scripts:
            if code in seen:
                continue
            seen.add(code)
            one = new_result('')
            rate_code(one, code, kind, ctx)
            for pts, why, *_ in one['reasons']:
                if pts >= 45:
                    add(r, pts, why)
    if subs:
        merge_members(r, subs)
    return whole


def analyze_chm(r, data, ctx, depth):
    add(r, 12, 'compiled help file (.chm) - can run scripts, rarely sent by legitimate sources')
    if help_pages(r, data, ctx, depth):
        return
    low = bytes(data[:16 * MB]).lower()
    # (every help file with a "related topics" button has an object of this kind, and "shortcut" is a word of any manual)
    if re.search(rb'adodb|wscript\.shell|powershell|mshta|cmd\.exe|<param[^<>]{0,100}\bshortcut\b|\bitem1["\'\s][^<>]{0,60}value=["\']?,', low):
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


def installs_unsigned(zf):
    """Has this app package the mark in its publisher's name with which Windows installs one without a signature (or can that not be told)?"""
    try:
        with zf.open('AppxManifest.xml') as f:
            return b'2.25.311729368913984317654407730594956997722' in f.read(1 * MB)
    except Exception:
        return True


def check_jar_classes(r, zf, infos, ctx):
    wanted = {x for _, _, needles, _, _ in JAR_RULES for x in needles} | {b'accesstoken', b'discord.com/api/webhooks',
                                                                         b'http', b'session', b'post'}
    import javacode
    b, n, together = set(), 0, {}       # the needles seen in any class, not the classes themselves (memory)
    # Words that say little when they are spread over a whole program: a loader of mods has all of them somewhere. In one
    # and the same class they belong together.
    loads = token = False
    others = {b'lunarclient', b'.feather'}      # also how mods tell which launcher they run in
    wanted -= others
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
            for pts, why in javacode.signs(c, ctx):
                together[why] = max(pts, together.get(why, 0))
            c = c.lower()
            here = {x for x in wanted if x in c}
            b |= here
            loads = loads or b'http' in here and (b'java/net/urlclassloader' in here or b'defineclass' in here)
            token = token or {b'accesstoken', b'http', b'post'} <= here and b'session' in here
            if b'accounts' in c:
                b.update(x for x in others if x in c)
        except Exception as e:
            if nm.endswith('.class'):
                incomplete(r, f'classes in this Java archive could not be read ({e.__class__.__name__})')
    for why, pts in together.items():
        if why not in [x[1] for x in r['reasons']]:
            add(r, pts, why)
    # (an archive of translations reads and starts nothing, whatever words its texts have)
    code = any(zi.filename.lower().rstrip('/').endswith(('.class', '.jar')) for zi in infos)
    java = java_itself(infos)
    for pts, text, needles, need, hard in JAR_RULES:
        if (not code or java and not hard) and text.startswith(('mod reads', 'mod downloads', 'mod runs')):
            continue
        hits = [x.decode() for x in needles if x in b]
        if len(hits) >= need:
            if hard:
                r['known_malware'] = True
            if text.startswith('mod downloads and loads') and not loads:
                pts, text = 6, 'loads extra code while running'
            add(r, pts, f'{text} ({", ".join(hits[:3])})', hard)
    if b'accesstoken' in b and (b'discord.com/api/webhooks' in b or b'http' in b and b'session' in b and b'post' in b):
        if b'discord.com/api/webhooks' not in b and any(zi.filename.lower() == 'net/minecraft/client/main/main.class' for zi in infos):
            add(r, 4, 'is the Minecraft game itself, which signs you in')
        elif token or b'discord.com/api/webhooks' in b:
            add(r, 15, 'mod handles your Minecraft session token and sends web requests')
        elif any(zi.filename.lower() == 'net/minecraftforge/common/forgeversion.class' for zi in infos):
            add(r, 4, 'is Forge itself, which loads mods and passes your sign-in on to the game')
        else:
            add(r, 5, 'names your Minecraft session token, and sends web requests elsewhere')
    # nested jars (jar-in-jar is normal for Forge/Fabric, but executables are not)
    for zi in infos:
        # (a .dll is how Java libraries bring along their Windows part; it is rated by itself, like any file in an archive)
        # (without any code of Java's in it, nothing in the archive can start it: then it is only a store of files, like a zip)
        if code and ext_of(zi.filename) in (EXEC - {'dll'}) | {'ps1', 'bat', 'cmd', 'vbs'} and not starts_only_java(zf, zi):
            add(r, 25, f'Java/Minecraft archive carries a Windows program/script ({zi.filename})')
            break


_JAVA_OWN = 'java/', 'javax/', 'jdk/', 'sun/', 'com/sun/', 'com/oracle/', 'org/omg/', 'org/w3c/', 'org/xml/', 'org/ietf/', 'org/jcp/', 'meta-inf/'


def java_itself(infos):
    """Is this the library that Java 8 and older consist of (rt.jar)? It has everything a program can ask Java for. Only when nothing
    else is in it."""
    return len(infos) > 10000 and any(zi.filename == 'java/lang/Object.class' for zi in infos) and all(zi.filename.lower().startswith(_JAVA_OWN) for zi in infos)


_ONLY_JAVA = re.compile(r'(?:@?echo off|@?(?:rem|::)(?![^\n]*[&|<>^])[^\n]*|pause|cd /d "?%~dp0"?|"?javaw?(?:\.exe)?"?(?: (?:@?[\w./+-]+(?:[=:][\w./+-]+)?|%\*|"%\*"))+)?', re.I)


def starts_only_java(zf, zi):
    """A batch file that does nothing but start Java with files that lie beside it, as Forge's installer brings along for servers.
    No line has a sign that joins commands or leads to somewhere else, and no web address."""
    if ext_of(zi.filename) not in ('bat', 'cmd') or zi.file_size > 8 * KB:
        return False
    try:
        with zf.open(zi) as fh:
            t = fh.read(8 * KB + 1).decode('ascii')
    except Exception:                                                   # damaged, encrypted, or not plain letters
        return False
    return len(t) <= 8 * KB and '//' not in t and '\0' not in t and all(_ONLY_JAVA.fullmatch(x.strip()) for x in t.replace('\r\n', '\n').split('\n'))


def remote_relationship(t):
    """Whether a (lower-case) .rels text has a template, object or frame relationship that points off this PC: a web
    address or a network share. "http" somewhere in the file is not enough (every relationship type is itself an
    http://schemas... name), and a template on a local drive is normal. Quotes, spaces round "=" and &#104;-style
    character references are all read the way Office reads them."""
    import html
    for m in re.finditer(r'<(?:[\w.-]{1,50}:)?relationship\b[^>]{0,4000}>', t):
        el = html.unescape(m.group(0))
        at = {k: (a or b).strip() for k, a, b in re.findall(r'\b(type|target|targetmode)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', el)}
        if at.get('targetmode') != 'external' or not re.search(r'/(attachedtemplate|oleobject|frame)$', at.get('type', '')):
            continue
        # "mhtml:http://..." and "script:http://..." fetch the address behind the prefix just the same
        tg = re.sub(r'^(?:(?:mhtml|script|scriptlet|url):\s{0,20}){1,20}', '', at.get('target', '').replace('\\', '/'))
        if re.match(r'(https?|ftp):', tg) or tg.startswith('//') or re.match(r'file:/{2}[^/]', tg) or re.match(r'file:/{4}', tg):
            return True
    return False


# DDE: a field in a Word file or a link in an Excel file that asks another program for a value. The "program" can be cmd,
# with a command as what is asked for. Links to Excel, Word or a trading program are what it was made for.
_DDE_NAMES = (r'(?:cmd|power' r'shell|pwsh|ms' r'hta|rund' r'll32|regs' r'vr32|[cw]script|msiexec|certutil|bitsadmin|msbuild|installutil|'
              r'forfiles|explorer|wmic|curl|control|hh)')
_DDE_SERVICE = re.compile(r'(?:.*[\\/])?' + _DDE_NAMES + r'(?:\.exe)?', re.I | re.S)
_DDE_TOPIC = re.compile(r'[\\/]' + _DDE_NAMES + r'\.exe\b', re.I)
_DDE_FIELD = re.compile('\x13\\s{0,20}dde(?:auto)?(?![a-z])\\s{0,20}([^\x14\x15]{0,2000})', re.I)
_DDE_QUOTE = re.compile('\x13\\s{0,20}quote\\s{1,20}((?:\\d{1,5}[\\s"]{1,5}){0,999}\\d{1,5}[\\s"]{0,5})(?:\x14[^\x13\x15]{0,2000})?\x15', re.I)
_DDE_WORDS = re.compile(r'\s{0,20}(?:"((?:\\.|[^"\\]){0,1000})"|(\S{1,1000}))\s{0,20}(.*)', re.S)
_FIELD_XML = re.compile(r'<(?:\w{1,20}:)?(?:fldchar\b[^<>]{0,300}?fldchartype\s{0,5}=\s{0,5}["\'](begin|separate|end)|instrtext\b[^<>]{0,300}>([^<]{0,4000})|'
                        r'fldsimple\b[^<>]{0,300}?instr\s{0,5}=\s{0,5}(?:"([^"<>]{0,4000})"|\'([^\'<>]{0,4000})\'))', re.I)
_DDE_LINK = re.compile(r'<(?:\w{1,20}:)?ddelink\b([^<>]{0,8000})>', re.I)
_DDE_CELL = re.compile(r'\b(' + _DDE_NAMES + r'(?:\.exe)?|msexcel)\s{0,5}\|\s{0,5}', re.I)
_DDE_CELL_START = re.compile(r'(?:\A|")\s{0,20}[=+@-]')
_DDE_BOOK = re.compile(rb'(?:.*[^a-z])?(' + _DDE_NAMES.encode() + rb'(?:\.exe)?|msexcel)', re.I | re.S)
_DDE_ASKED = re.compile(rb'\x03(?:(?<=[A-Za-z2]\x03)([\x20-\x7e]{1,255})|\0(?<=[A-Za-z2]\0\x03\0)((?:[\x20-\x7e]\0){1,255}))')
DDE_LINKS = 5000                        # so many are read in one document


def dde_fields(text):
    """(service, what it is asked for) for every DDE field in a text where \\x13, \\x14 and \\x15 begin, divide and end a
    field, as Word has them. The service is None when other fields put it together."""
    for _ in range(10):                             # letters given by their numbers: { QUOTE 99 109 100 }
        new = _DDE_QUOTE.sub(lambda m: ''.join(chr(min(int(n), 0xFFFF)) for n in re.findall(r'\d+', m[1])), text)
        if new == text:
            break
        text = new
    for m in itertools.islice(_DDE_FIELD.finditer(text), DDE_LINKS):
        w = _DDE_WORDS.match(m[1])
        if '\x13' in m[1]:
            yield None, m[1]
        elif w:
            yield (w[1] or w[2] or '').replace('\\\\', '\\'), w[3].replace('\\\\', '\\')


def dde_cells(text):
    """(service, what it is asked for) for every formula in a table in text that asks another program: =program|'what'!A1"""
    for m in _DDE_CELL.finditer(text):
        end = text.find('!', m.end(), m.end() + 2001)
        if end <= m.end() or '\n' in (topic := text[m.end():end]) or '\r' in topic:
            continue
        before = text[max(0, m.start() - 225):m.start()]                  # the cell so far; it begins behind one of these signs
        at = max(before.rfind(x) for x in ',;\t\r\n|')
        unknown = m.start() > 225 if at < 0 else before[at] == '|'                     # (then only a quote can begin it)
        if _DDE_CELL_START.search('x' * unknown + before[at + 1:]):
            yield m[1], topic


def dde_check(r, found, ctx=None):
    """found: (service, what it is asked for) of the DDE links in a document."""
    for service, topic in itertools.islice(found, 2 * DDE_LINKS):
        if service is None:
            add(r, 30, 'document puts together the program for a DDE link out of other fields, so it cannot be seen which one')
        elif _DDE_SERVICE.fullmatch(service.strip()) or _DDE_TOPIC.search(topic):
            add(r, 45, 'document has Word or Excel start a program with a command (a DDE link), which needs no macro')
            rate_code(r, service + ' ' + topic, ctx=ctx)
            break


def xlsb_links(b):
    """(program, what it is asked for) of the DDE links in the binary form of an Excel link (.xlsb)."""
    def text(i):
        n = struct.unpack_from('<I', b, i)[0]
        if n > 32767 or i + 4 + 2 * n > len(b):
            raise ValueError
        return b[i + 4:i + 4 + 2 * n].decode('utf-16-le', 'replace'), i + 4 + 2 * n
    i, found = 0, []
    for _ in range(200_000):
        if i + 2 > len(b) or len(found) >= DDE_LINKS:
            break
        i += 1 + (b[i] >> 7)                            # the kind of record: one byte or two
        size = 0
        for k in range(4):                              # its size: up to four bytes of 7 bits
            if i >= len(b):
                return found
            size |= (b[i] & 127) << 7 * k
            i += 1
            if b[i - 1] < 128:
                break
        if size >= 10 and b[i:i + 2] == b'\1\0':        # a link of kind 1, which is DDE
            try:
                service, at = text(i + 2)
                found.append((service, text(at)[0]))
            except (ValueError, struct.error):
                pass
        i += size
    return found


def active_mime(b):
    """The macros in an ActiveMime block, in which Office packs them for a document saved as a web page or as XML: a short
    head, then the same container as in a .doc, compressed. b'' when they cannot be read."""
    for m in itertools.islice(re.finditer(rb'\x78[\x01\x5e\x9c\xda]', b[:4 * KB]), 100):
        try:
            if zlib.decompressobj().decompress(b[m.start():m.start() + 4 * KB], 4) == b'\xd0\xcf\x11\xe0':
                return zlib.decompressobj().decompress(b[m.start():], 32 * MB)
        except zlib.error:
            continue
    return b''


# The start of an ActiveMime block, and of the container of macros itself, both as base64
_MSO_TEXT = re.compile(rb'QWN0aXZlTWltZ[A-Za-z0-9+/=\s]{40,}')
_MSO_XML = re.compile(rb'(?:QWN0aXZlTWltZ|0M8R4KGxGuE)[A-Za-z0-9+/=\s]{40,}')


def packed_macros(r, data, ctx):
    """The macros of a Word document that was saved as a web page (.mht) or as XML."""
    import base64
    b = bytes(data[:32 * MB])
    xml = b'schemas.microsoft.com/office' in b
    for m in itertools.islice((_MSO_XML if xml else _MSO_TEXT).finditer(b), 20):
        raw = re.sub(rb'[^A-Za-z0-9+/]', b'', m[0])
        try:
            blob = base64.b64decode(raw[:len(raw) // 4 * 4])
        except ValueError:
            continue
        if blob[:10] == b'ActiveMime':
            analyze_mso(r, blob, ctx)
        elif blob[:4] == b'\xd0\xcf\x11\xe0':
            analyze_ole(r, blob, 'a.doc', ctx)


def analyze_mso(r, b, ctx):
    macros = active_mime(bytes(b[:32 * MB]))
    if macros:
        analyze_ole(r, macros, 'a.doc', ctx)
    else:
        incomplete(r, 'the packed macros of this document could not be read')


_ODF_MODULE = re.compile(r'<script:module\b[^<>]{0,2000}>([^<]{1,4000000})<|<ooo:source-code\b[^<>]{0,300}>([^<]{1,4000000})<', re.I)
_ODF_EVENT = re.compile(r'<[\w.-]{0,40}:?event-listener\b([^<>]{0,4000})>', re.I)
_ODF_START = re.compile(r'event-name\s{0,5}=\s{0,5}["\'](?:dom:(?:load|unload|focus)|office:(?:load-finished|view-created|start-app|print|layout-finished))["\']', re.I)


def odf_macros(r, texts, ctx):
    """The macros of a LibreOffice or OpenOffice document. texts: its parts, or the whole file when it is one text."""
    import html
    code = '\n'.join(html.unescape(m[1] or m[2]) for t in texts for m in _ODF_MODULE.finditer(t))
    if not code.strip():
        return
    add(r, 18, 'LibreOffice document with macros')
    src = code.lower()
    analyze_script_text(r, src, 'macro: ', ctx)
    strong_signs(r, src, ctx)
    macro_signs(r, src)
    hidden_code(r, code, 'vbs', ctx)
    sent_by_a_script(r, 'vbs', [code])
    act = [w for w, rx in _MACRO_ACTS if rx.search(src.encode('utf-8', 'replace'))]
    if act and any('vnd.sun.star.script:' in m[1].lower() and _ODF_START.search(m[1]) for t in texts for m in _ODF_EVENT.finditer(t)):
        add(r, 30, f'macro runs by itself when opened and can launch programs or download ({", ".join(act[:3])})')


def odf_parts(r, zf, infos, ctx):
    texts = []
    for zi in infos:
        name = zi.filename.lower().replace('\\', '/')
        if name not in ('content.xml', 'styles.xml') and not (name.startswith('basic/') and name.endswith('.xml')):
            continue
        if ctx_expired(ctx) or len(texts) >= 500:
            incomplete(r, 'not every part of this document was read (time limit)')
            break
        try:
            with zf.open(zi) as fh:
                raw = fh.read(16 * MB)
        except Exception:
            continue                                    # (said when the files inside are opened)
        ctx['budget'] -= len(raw)
        texts.append(raw.decode('utf-8', 'replace'))
    odf_macros(r, texts, ctx)


def xml_fields(t):
    """The fields in the XML of a Word document as one text, in which \\x13, \\x14 and \\x15 begin, divide and end a field."""
    import html
    fields = []
    for m in _FIELD_XML.finditer(t):
        kind, part, simple = m[1], m[2], m[3] or m[4]
        fields.append({'begin': '\x13', 'separate': '\x14', 'end': '\x15'}[kind.lower()] if kind else
                      '\x13' + html.unescape(simple) + '\x15' if simple else html.unescape(part or ''))
    return ''.join(fields)


def office_dde(r, zf, infos, ctx):
    """The DDE fields of a .docx and the DDE links of an .xlsx or .xlsb."""
    import html
    for zi in infos:
        name = zi.filename.lower().replace('\\', '/')
        binary = name.endswith('.bin') and 'externallinks/' in name
        if not binary and (not name.endswith('.xml') or not (name.startswith('word/') and name.count('/') == 1 or 'externallinks/' in name)):
            continue
        if ctx_expired(ctx):
            incomplete(r, 'not every part of this document was read (time limit)')
            return
        try:
            with zf.open(zi) as fh:
                raw = fh.read(16 * MB)
        except Exception:
            continue                                    # (said when the files inside are opened)
        ctx['budget'] -= len(raw)
        if binary:
            dde_check(r, xlsb_links(raw), ctx)
            continue
        t = raw.decode('utf-16' if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8', 'replace')
        if name.startswith('word/'):
            dde_check(r, dde_fields(xml_fields(t)), ctx)
        else:
            at = [{k.lower(): html.unescape(a or b) for k, a, b in re.findall(r'\b(ddeservice|ddetopic)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', m[1], re.I)}
                  for m in _DDE_LINK.finditer(t)]
            dde_check(r, [(x.get('ddeservice', ''), x.get('ddetopic', '')) for x in at], ctx)


def ole_dde(r, b, ctx):
    """The same in the old formats: a field in a .doc, a link to another program in an .xls."""
    found = []
    for form, raw in ('latin1', re.finditer(rb'\x13\s{0,20}[Dd][Dd][Ee][^\x15]{1,2000}\x15?', b)), (
            'utf-16-le', re.finditer(rb'\x13\0(?:\s\0){0,20}[Dd]\0[Dd]\0[Ee]\0(?:[^\x15]\0){1,2000}(?:\x15\0)?', b)):
        for m in itertools.islice(raw, DDE_LINKS):
            found += dde_fields(m[0].decode(form, 'replace'))
    # (searched from the 3 that stands between the name of the program and what it is asked for)
    for m in itertools.islice(_DDE_ASKED.finditer(b), 200_000):
        before = b[max(0, m.start() - 40):m.start()]
        service = _DDE_BOOK.fullmatch(before.replace(b'\0', b'') if m[2] else before)
        if service:
            found.append((service[1].decode(), (m[1] or m[2].replace(b'\0', b'')).decode()))
    dde_check(r, found, ctx)


def rtf_dde(r, b, ctx):
    found = []
    for m in itertools.islice(re.finditer(rb'\\fldinst', b), 2000):
        t = b[m.end():m.end() + 6000].split(b'\\fldrslt')[0]
        t = re.sub(rb"\\'([0-9a-fA-F]{2})", lambda x: bytes([int(x[1], 16)]) if x[1] != b'5c' else b'\\\\', t)
        t = re.sub(rb'\\([\\{}])|\\\*|\\[a-zA-Z]{1,32}-?\d{0,10} ?|[{}\r\n]', lambda x: x[1] or b'', t)
        if re.match(rb'\s{0,20}dde', t, re.I):
            found += dde_fields('\x13' + t.decode('latin1') + '\x15')
    dde_check(r, found, ctx)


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


def zip_unicode_name(raw, extra):
    """The second name a zip entry can carry in its header (field 0x7075), or ''. It only counts when it goes with the
    first name, raw, by its checksum."""
    want, i = b'\x01' + struct.pack('<I', zlib.crc32(raw)), 0
    while i + 4 <= len(extra):
        end = i + 4 + int.from_bytes(extra[i + 2:i + 4], 'little')
        if extra[i:i + 2] == b'up' and extra[i + 4:i + 9] == want:
            return extra[i + 9:end].decode('utf-8', 'replace').split('\0')[0]
        i = end
    return ''


ZIP_PARTS = {'rels', 'bin', 'class'}        # Office and Java find these by the plain name


def zip_other_names(zi, local):
    """An entry can have two names: the plain one and a Unicode one, which can also differ between its two headers.
    zipfile gives only one of them, and other programs unpack under the other. Honest archives have the same name twice,
    at most with other letters, so only names with another extension are returned, and only when one of them is a kind
    of file that matters. zi.filename becomes the name that matters most (a program or script first)."""
    names = [zi.filename]
    for n in (zi.orig_filename.split('\0')[0], local):
        if n and ext_of(n) not in [ext_of(x) for x in names]:
            names.append(n)
    if len(names) > 1 and any(ext_of(n) in INTERESTING_EXT | ZIP_PARTS for n in names):
        zi.filename = max(names, key=lambda n: (ext_of(n) in DANGEROUS, ext_of(n) in ZIP_PARTS, ext_of(n) in INTERESTING_EXT))
        names.remove(zi.filename)
        return names
    return []


class OtherPacking:
    """The files of a zip that are packed with Zstandard, XZ or PPMd. Windows 11 opens such a zip, Python does not. Windows' tar.exe
    unpacks them: it gets a zip with only these files, as they are packed and named by their number, from a temporary copy, and
    what it writes is read here. No unpacked file is written to the disk. Size and checksum have to be those in the zip's own list.
    (Through a pipe tar.exe loses the first block of a zip: it tries to go back in it.)"""
    METHODS = {93, 95, 98}

    def __init__(self, src, entries, ctx, most=1 * GB):
        self.src, self.ctx, self.p, self.tar, self.at, self.copy, self.dir = src, ctx, None, None, -1, None, None
        self.entries, self.places, self.starts, room = [], [], 0, most
        for zi in entries:
            if zi.compress_type in self.METHODS and not zi.flag_bits & 1 and 0 < zi.compress_size <= 256 * MB and zi.file_size <= room:
                room -= zi.file_size
                self.entries.append(zi)
        self.number = {id(zi): k for k, zi in enumerate(self.entries)}

    def _write(self):
        self.dir = work_folder()
        self.copy = open(os.path.join(self.dir, 'packed.bin'), 'w+b')
        for k, zi in enumerate(self.entries):
            self.src.seek(zi.header_offset)
            h = self.src.read(30)
            if len(h) < 30 or h[:4] != b'PK\x03\x04':
                self.places.append(None)
                continue
            self.src.seek(zi.header_offset + 30 + sum(struct.unpack('<HH', h[26:30])))
            raw, name = self.src.read(zi.compress_size), b'%d' % k
            self.places.append((self.copy.tell(), len(raw)))
            self.copy.write(struct.pack('<4sHHHHHIIIHH', b'PK\x03\x04', 63, 0, zi.compress_type, 0, 33, zi.CRC, len(raw), zi.file_size, len(name), 0) + name)
            self.copy.write(raw)

    def _start(self, first, alone=False):
        """tar.exe reads the list at the end, so for a new start a new list, with the files from here on or only this one, is put behind
        the old one."""
        self._stop()
        self.starts += 1
        if not TAR_EXE or not os.path.isfile(TAR_EXE):
            raise NotImplementedError
        if self.copy is None:
            self._write()
        at, n = self.copy.seek(0, 2), 0
        for k, zi in enumerate(self.entries[first:first + 1 if alone else None], first):
            if self.places[k]:
                (place, size), name = self.places[k], b'%d' % k
                self.copy.write(struct.pack('<4sHHHHHHIIIHHHHHII', b'PK\x01\x02', 63, 63, 0, zi.compress_type, 0, 33, zi.CRC, size, zi.file_size, len(name), 0, 0, 0, 0, 0,
                                            place) + name)
                n += 1
        self.copy.write(struct.pack('<4sHHHHIIH', b'PK\x05\x06', 0, 0, n, n, self.copy.tell() - at, at, 0))
        self.copy.flush()
        self.copy.seek(0)
        self.p = subprocess.Popen([TAR_EXE, '-cf', '-', '--format', 'pax', '@-'], stdin=self.copy, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  cwd=os.path.dirname(TAR_EXE), creationflags=(0x08000000 | 0x00004000) if IS_WINDOWS else 0)
        self.timer = threading.Timer(max(1.0, min(UNPACK_SECONDS, self.ctx['deadline'] - time.time())), self.p.kill)
        self.timer.daemon = True
        self.timer.start()

    def _next(self, k):
        try:
            if self.tar is None:
                self.tar = tarfile.open(fileobj=io.BufferedReader(_Capped(self.p.stdout, 2 * GB), 1 * MB), mode='r|')
            for ti in self.tar:
                if int(ti.name) >= k:
                    return ti if int(ti.name) == k else None
        except (tarfile.TarError, OSError, ValueError, EOFError):
            pass
        return None

    def read(self, zi, most):
        """The first `most` bytes of this file. The files have to be asked for in their order; any may be left out."""
        k = self.number.get(id(zi))
        if k is None or k <= self.at:
            raise NotImplementedError
        self.at, data = k, None
        if self.p:
            data = self._data(k, zi, most)
        # The first one; or it stopped at a damaged file before this one, or at one behind it: then the end of this one is lost as
        # well, and it is unpacked alone. (Every damaged file costs two starts.)
        for alone in (False, True):
            if data is None and self.starts < 100 and not ctx_expired(self.ctx):
                self._start(k, alone)
                data = self._data(k, zi, most)
        if data is None:
            raise NotImplementedError
        if len(data) == zi.file_size and zlib.crc32(data) != zi.CRC:
            raise zipfile.BadZipFile('wrong checksum')
        return data

    def _data(self, k, zi, most):
        ti = self._next(k)
        if ti is None or ti.size != zi.file_size:
            return None
        try:
            data = self.tar.extractfile(ti).read(most)
        except (tarfile.TarError, OSError, EOFError):
            return None
        return data if len(data) >= min(most, zi.file_size) else None

    def _stop(self):
        if self.p is not None:
            self.timer.cancel()
            self.p.kill()
            self.p.stdout.close()
            self.p.wait(10)
        self.p = self.tar = None

    def close(self):
        self._stop()
        if self.copy is not None:
            self.copy.close()
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
        self.copy = self.dir = None


def read_most(name, size, depth=1, ctx=None):
    """How much of a file in an archive is read. A script or web page may be longer than that and still run, and packs to next to
    nothing when it is mostly filler, so more of it is read (all but its first part is only searched, see far_text). Of an archive
    in an archive too: a zip has its list at the end. (Only of one that is not inside a third, or they would all be in memory.)
    And of a program: its signature and what a setup carries are behind it. (Not when that would leave too little for the rest.
    Of a larger one this much: what it says is searched that far.)"""
    ext = ext_of(name)
    whole = ext in DRESSED_EXT or not depth and (ext in ARCHIVE or ext in EXEC and ctx is not None
                                                 and ctx['budget'] > 512 * MB and ctx['deadline'] - time.time() > 55)
    return 256 * MB if whole else 64 * MB


def zip_read(zf, zi, most, other):
    """The first `most` bytes of a file in a zip."""
    if zi.compress_type in OtherPacking.METHODS:
        return other.read(zi, most)
    with zf.open(zi) as fh:
        return fh.read(most)


def analyze_zip(r, src, name, ctx, depth, cut=0):
    """cut: how much of the zip was read, when that was not all of it."""
    others = []
    try:
        _analyze_zip(r, src, name, ctx, depth, others, cut)
    finally:
        for other in others:
            other.close()                                           # whatever happened in between, no copy stays


def unlisted_files(r, src, infos, spans, end, name, ctx, depth, cut=0, broken=False, known=()):
    """Files in the zip that its own list does not mention (see zipgaps.py), checked as a zip of their own: [result] or []."""
    import zipgaps
    try:
        found, whole = zipgaps.unlisted(src, spans, end)
    except (OSError, struct.error):
        return []
    if not whole:
        incomplete(r, 'not every file that this archive leaves out of its own list was checked (size limit)')
    if not found:
        return []
    if cut or broken:
        found = zipgaps.mended(found)
    listed = {zi.orig_filename for zi in infos}
    names = [x[4].decode('utf-8' if x[0] & 0x800 else 'cp437', 'replace') for x in found]
    # (known: names in a list that zipfile does not read. Such a file is opened here as well, but nothing hides it)
    risky = [x for x, y in zip(names, found) if ext_of(x) in DANGEROUS and x not in listed and y[4] not in known]
    if risky and not cut and not broken:                   # (the list stands at the end of a zip, so it is missing when the end is)
        add(r, 25, f'hides {len(risky)} program/script file(s) from its own list of files, e.g. "{risky[0][-60:]}": some programs '
                   f'unpack them, others do not show them')
    what = '(the part that was read)' if cut else '(the part that is there)' if broken else '(not in its list)'
    sub = new_result(f'{r["path"]}!{what}')
    sub['name'] = what
    sub['part_only'] = bool(cut or broken)
    try:
        analyze_blob(sub, 'unlisted.' + (ext_of(name) or 'zip'), zipgaps.rebuild(found), ctx, depth + 1, kind='zip')
    except Exception as e:
        sub['error'] = str(e)[:100]
        incomplete(r, 'files that this archive leaves out of its own list could not be checked')
    sub.pop('part_only')
    return [finalize(sub) or sub]


def _analyze_zip(r, src, name, ctx, depth, copies, cut=0):
    if zip_fake_end(src):
        add(r, 45, 'zip hides a second, fake "end of archive" marker so some scanners see it as empty', True)
    n, cd = zip_entry_count(src)
    if n > 100000 or cd > 16 * MB:
        bomb(r, f'{n:,} entries (designed to exhaust programs that list or extract it)' if n > 100000 else
             f'{human(cd)} file list (designed to exhaust programs that list or extract it)')
        return
    try:
        zf = zipfile.ZipFile(src)
        infos = zf.infolist()
    except Exception as e:
        if cut:
            incomplete(r, f'only the first {human(cut)} of this archive was read')
        else:
            add(r, 10, f'damaged or unusual archive ({e.__class__.__name__}) - antivirus may not see inside')
            _incomplete(r, 'the archive could not be opened, so its contents were not checked')
        src.seek(0, 2)
        end, broken, own, spans, subs, known = src.tell(), False, [], [], [], set()
        if not cut:
            import zipgaps
            try:
                own, spans, whole = zipgaps.listed(src, end, known)
                broken = not own and zipgaps.broken_off(src, end)
            except (OSError, struct.error):
                pass
        if own and depth < MAX_NEST:                           # Windows opens it all the same, so what its list names is checked
            sub = new_result(r['path'] + '!(its files)')
            sub['name'] = '(its files)'
            try:
                analyze_blob(sub, 'listed.' + (ext_of(name) or 'zip'), zipgaps.rebuild(own), ctx, depth + 1, kind='zip')
            except Exception as e:
                sub['error'] = str(e)[:100]
            subs.append(finalize(sub) or sub)
            if not whole:
                incomplete(r, 'not every file in this archive was checked (size limit)')
        merge_members(r, subs + unlisted_files(r, src, [], spans, end, name, ctx, depth, cut, broken, known))
        return
    ext = ext_of(name)
    n = len(infos)
    tc = sum(i.compress_size for i in infos)
    tu = sum(i.file_size for i in infos)
    r['details']['archive'] = f'{n:,} entries, {human(tc)} packed -> {human(tu)} unpacked'
    if n > 100000:
        bomb(r, f'{n:,} entries (designed to exhaust programs that list or extract it)')
    if tu > 2 * GB and tu > 200 * max(tc, 1):
        bomb(r, f'claims to unpack to {human(tu)} from only {human(tc)} ({tu // max(tc, 1):,}x)')
    # overlapping entries = non-recursive "Fifield" zip bomb
    spans, bad, others, dressed = [], 0, {}, []
    for zi in infos[:60000]:
        local = ''
        try:
            src.seek(zi.header_offset)
            h = src.read(30)
            if len(h) < 30 or h[:4] != b'PK\x03\x04':
                bad += 1
                continue
            nl, el = struct.unpack('<HH', h[26:30])
            spans.append((zi.header_offset, zi.header_offset + 30 + nl + el + zi.compress_size))
            if el:
                h = src.read(nl + el)
                local = zip_unicode_name(h[:nl], h[nl:])
        except Exception:
            bad += 1
        finally:
            if local or zi.orig_filename != zi.filename:
                more = zip_other_names(zi, local)
                if more:
                    others[id(zi)] = more
                    plain = [x for x in more if ext_of(x) not in DANGEROUS]
                    if ext_of(zi.filename) in DANGEROUS and plain:
                        dressed.append((zi.filename, plain[0]))
    spans.sort()
    overl = sum(1 for a, b in zip(spans, spans[1:]) if b[0] < a[1])
    if overl:
        bomb(r, f'{overl:,} entries overlap and reuse the same data (non-recursive zip bomb technique)')
    if bad:
        add(r, 10, f'{bad} entries point to invalid data (malformed on purpose?)')
    if dressed:
        add(r, 30, f'"{dressed[0][0][:60]}" inside has a second name, "{dressed[0][1][:60]}", so some programs do not show '
                   f'that it is a program or script')
    names_low = [(zi.filename.rstrip('/') if zi.file_size else zi.filename).lower() for zi in infos]
    if any(x.endswith('vbaproject.bin') for x in names_low):
        add(r, 18, 'Office document with macros')
    if ext in OFFICE or 'word/document.xml' in names_low or 'xl/workbook.xml' in names_low \
            or 'ppt/presentation.xml' in names_low:
        for zi in infos:
            if zi.filename.lower().endswith('.rels'):
                if ctx_expired(ctx) or zi.file_size > 8 * MB:
                    incomplete(r, 'not every relationship file in this document was read (time/size limit)')
                    break
                try:
                    with zf.open(zi) as fh:
                        t = fh.read(8 * MB)
                except Exception:
                    continue
                ctx['budget'] -= len(t)
                if remote_relationship(t.decode('utf-16' if t[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8', 'replace').lower()):
                    add(r, 30, 'Office document loads a remote template/object from the internet when opened')
                    break
        office_dde(r, zf, infos, ctx)
        officeways.package(r, zf, infos, ctx)
    elif 'content.xml' in names_low and 'mimetype' in names_low:
        officeways.package(r, zf, infos, ctx)
    if any(x.startswith('basic/') for x in names_low) and 'content.xml' in names_low:
        odf_parts(r, zf, infos, ctx)
    if ext == 'jar' or any(x.endswith('.class') for x in names_low[:400]) or 'meta-inf/mods.toml' in names_low \
            or 'fabric.mod.json' in names_low:
        r['details']['type'] = 'Java archive / Minecraft mod'
        check_jar_classes(r, zf, infos, ctx)
    if ext in ('msix', 'appx', 'msixbundle', 'appxbundle') and not r.get('part_only') and not any('appxsignature.p7x' in x for x in names_low):
        add(r, 20 if any(ext_of(x) in DANGEROUS for x in names_low) and installs_unsigned(zf) else 10, 'app package without a signature')       # (Windows installs none, but for that mark)
    # 1. the central directory only (nothing decompressed): traversal, names, passwords, padding, what to open
    enc, enc_exec, todo, rest = 0, 0, [], []
    members = unlisted_files(r, src, infos, spans, zf.start_dir, name, ctx, depth) if n <= 60000 else []
    dangerous_names = []
    if n > 60000:
        incomplete(r, f'only the first 60,000 of {n:,} entries were checked')
    for zi in infos[:60000]:
        mname = zi.filename.rstrip('/') if zi.file_size else zi.filename       # a "folder" with contents is a file
        mext = ext_of(mname)
        parts = mname.replace('\\', '/').split('/')
        if '..' in parts or mname.startswith(('/', '\\')) and mname.strip('/\\') or re.match(r'^[a-zA-Z]:', mname):       # ("/" alone is the folder itself)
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
        if mext in DANGEROUS and not (ext == 'jar' and mext in ('jar', 'js')):      # (the libraries that mods need, and scripts of web pages)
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
    # In an Office file a large part can also be the macros or an embedded document (its name need not say so).
    unopened, really = [], set()
    office = ext in OFFICE or '[content_types].xml' in names_low
    other = OtherPacking(src, rest[:PEEK_MAX], ctx)
    copies.append(other)
    for k, zi in enumerate(rest):
        if k >= PEEK_MAX or ctx_expired(ctx):
            incomplete(r, f'{len(rest) - k:,} large files inside were not looked at (limit)')
            break
        try:
            head = zip_read(zf, zi, 20, other)
            if is_program_start(head) or zi.filename.lower().endswith('vbaproject.bin') \
                    or office and head[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
                really.add(zi.filename)
                todo.append(zi)
        except Exception as e:
            unopened.append((zi.filename, e.__class__.__name__))
    other.close()
    # (the small ones first: a few hundred megabytes of harmless scripts in front would use up the time)
    todo.sort(key=lambda zi: (ext_of(zi.filename) not in DANGEROUS and zi.filename not in really, ext_of(zi.filename) in _IN_HUNDREDS,
                              ext_of(zi.filename) not in INTERESTING_EXT - SCRIPT_MORE, zi.file_size))
    over = looked = 0
    room = _Room(ctx=ctx)
    other = OtherPacking(src, todo[:2000], ctx)
    copies.append(other)
    for k, zi in enumerate(todo):
        if ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k + over:,} of {len(todo):,} files inside were not opened (time/size limit)')
            over = 0
            break
        # Small files with a harmless name take next to no time, and some programs bring hundreds (the time zones of
        # Tcl, which comes with Python's own window toolkit), so they have a limit of their own.
        large = zi.file_size > 256 * KB or zi.filename in really or ext_of(zi.filename) in INTERESTING_EXT
        full = large and not room.take(zi.file_size, zi.filename)
        if full and not room.may_look(zi.filename, zi.file_size) or looked >= 2000:
            over += 1
            continue
        mname = zi.filename.rstrip('/')
        try:
            data = zip_read(zf, zi, min(zi.file_size, read_most(zi.filename, zi.file_size, depth, ctx)) + 1, other)
            if full and not room.starts_something(zi.filename, data):
                ctx['budget'] -= len(data)
                over += 1
                continue
            if k >= 2000 and not large:
                # A game mod brings 20,000 small pictures and lists. Of these only what is something else than its name says,
                # or names a shell or tool of Windows, goes through all the rules.
                if len(data) == zi.file_size and _nothing_to_check(mname, data) and id(zi) not in others:
                    ctx['budget'] -= len(data)
                    continue
                looked += 1
        except Exception as e:
            if 'overlap' in str(e).lower():
                bomb(r, 'entries overlap (detected while reading)')
            else:
                unopened.append((mname, e.__class__.__name__))
            continue
        ctx['budget'] -= len(data)
        if len(data) > zi.file_size:
            bomb(r, f'"{mname[:60]}" unpacks to more than its declared size (lies about its contents)')
            continue
        subs = []
        for mname in [mname] + others.get(id(zi), []):
            sub = new_result(r['path'] + '!' + mname, zi.file_size)
            sub['name'] = os.path.basename(mname)
            listed_hash(sub, data)
            try:
                analyze_blob(sub, mname, data, ctx, depth + 1, size=zi.file_size)
            except Exception as e:
                sub['error'] = str(e)[:100]
            finalize(sub)
            subs.append(sub)
        members.append(worst_of(subs))
    other.close()
    if over:
        incomplete(r, f'{over:,} of {len(todo):,} files inside were not opened (too many)')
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
    import wrapping
    files = [(zi.filename, bool(zi.external_attr & 2) and zi.create_system in (0, 10, 11)) for zi in infos[:2000] if not zi.is_dir()]
    if ext in ('zip', '') and len(files) < 2000:
        def note(x):
            zi = next(z for z in infos if z.filename == x)
            try:
                return get_text(zf.read(zi), 64 * KB, True) if zi.file_size <= 64 * KB and not zi.flag_bits & 1 else ''
            except Exception:
                return ''
        r['chain'] = wrapping.depth(files, members)
        for pts, why in wrapping.signs(name, files, note, members, enc) + wrapping.chain(r['chain']):
            add(r, pts, why)
    merge_members(r, members)


def packed_signature(r, data, downloaded=False):
    """A program in an archive or a setup: is it signed? Asked only when its reasons would get it reported, and only a signature
    that is right in every way counts (see memsign.py). It counts as it does for a file on the disk."""
    if r.get('sig_status') or sum(p for p, t, h in r['reasons'] if p > 0) < 20:
        return
    try:
        import memsign
        sig = memsign.verify(data)
    except Exception:
        return
    if sig and sig[0] == 'Valid':
        r['downloaded'] = r['downloaded'] or downloaded      # (the container's: see analyze_file)
        apply_signature(r, *sig)


def worst_of(subs):
    """One file checked under each name it can be unpacked as: the result with the highest score."""
    sub = max(subs, key=lambda x: x['score'])
    sub['incomplete'] = any(x['incomplete'] for x in subs)
    return sub


def _shares(m):
    """A file whose points are capped together with those of others like it (see merge_members): nothing about it is
    hard evidence, and it is a program or does not rate High by itself."""
    return not (m['known_malware'] or m['bomb'] or any(h for p, t, h in m['reasons'] if p > 0)) \
        and (m.get('kind') == 'pe' or m['score'] < 45)


def _counting(members):
    """Those of the members (sorted by score) that give points: the three with the highest score. A file that counts in
    full keeps a place, whatever lies next to it: three odd DLLs, which share 19 points, must not push it out."""
    full = [m for m in members if m['score'] >= 20 and not _shares(m)]
    full.sort(key=lambda m: not (m['known_malware'] or m['bomb']))
    full = {id(m) for m in full[:3]}
    return [m for k, m in enumerate(members) if id(m) in full or k < 3 and (m['score'] < 20 or _shares(m))]


def _name_said(r, m):
    """The points a member got for its name alone, when the archive has them already for the same name."""
    said = {t for p, t, h in r['reasons']}
    return sum(p for p, t, h in m['reasons'] if t.startswith(('double extension "', 'its name is made to be taken for ')) and 'inside archive: ' + t in said)


def merge_members(r, members, app=False):
    members.sort(key=lambda m: -m['score'])
    r['members'] = [{'name': m['path'].split('!', 1)[-1], 'score': m['score'], 'level': m['level'],
                     'verdict': m['verdict'], 'why': [t for p, t, h in sorted(m['reasons'], key=lambda x: -x[0])[:4] if p > 0]}
                    for m in members[:50]]
    # The signature of a program inside an archive is checked (packed_signature), but not every kind of it, and the many
    # programs without one look like any other. Their soft "could do X" signals (imports, packing) add at most 19 points in total - MEDIUM at most. Hard
    # evidence (a disguised program, known malware, a bomb, a rule match) still counts in full.
    # app: the same for the scripts packed in an Electron app, unless one rates High by itself. Three install scripts
    # of a well-known test tool made VS Code's own archive Medium.
    # Everything else without hard evidence that does not rate High by itself adds at most 30 points in total, so
    # that a few Medium scripts in a project do not add up to a High archive. A small archive with just one such file
    # is not a sum: there the file counts in full.
    soft_left, mild_left = 19, 30
    if len(members) <= 3 and sum(1 for m in members if m['score'] >= 20) == 1:
        mild_left = 100
    for m in _counting(members):
        score = m['score'] - _name_said(r, m)
        if score >= 20:
            why = next((t for p, t, h in sorted(m['reasons'], key=lambda x: -x[0]) if p > 0), '')
            pts = score * 0.9
            if _shares(m):
                if m.get('kind') == 'pe' or app:
                    pts = min(pts, soft_left, 14 if m['score'] < 30 and m.get('kind') == 'pe' else 19)
                    soft_left -= pts
                if m['score'] < 45:
                    pts = min(pts, mild_left)
                    mild_left -= pts
            if pts > 0:
                add(r, pts, f'contains "{m["path"].split("!", 1)[-1][:60]}" ({m["level"]}): {why}',
                    hard=m['known_malware'] or m['bomb'])
    r['known_malware'] = r['known_malware'] or any(m['known_malware'] for m in members)
    r['bomb'] = r['bomb'] or any(m['bomb'] for m in members)
    if r['kind'] not in ('pe', 'ole'):          # an installer is a program; that its files are compiled goes without saying
        for m in members:
            if m.get('unread_code'):
                unread_code(r, m['unread_code'])
    gaps = [m for m in members if m.get('incomplete') or m.get('error')]
    if gaps:
        text = f'could not check all of "{gaps[0]["path"].split("!", 1)[-1][:60]}"' + (f' and {len(gaps) - 1} more' if len(gaps) > 1 else '')
        def quiet(m):
            return (m.get('packed_unread') or m.get('only_cut')) and not m.get('gap_scored') and not m.get('error')
        if all(quiet(m) and not m.get('packed_unread') for m in gaps):
            cut_short(r, text)          # only sizes that a reader stops at: said, but no points
        elif all(quiet(m) for m in gaps):
            add(r, 0, text)             # ordinary installers Ellis can't open: said, but no points (see finalize)
            _incomplete(r, text)
        else:
            incomplete(r, text, max(8 if m.get('error') else m.get('gap_scored') or 8 for m in gaps if not quiet(m)))


XZ_MEMLIMIT = 256 * MB          # an .xz file can ask for gigabytes of dictionary; refuse more than this


class _Gunzip:
    """zlib's reader for .gz, one member at a time, used like the ones for .bz2 and .xz."""

    def __init__(self):
        self._d, self.needs_input = zlib.decompressobj(31), True

    eof = property(lambda self: self._d.eof)
    unused_data = property(lambda self: self._d.unused_data)

    def decompress(self, raw, max_length):
        out = self._d.decompress(self._d.unconsumed_tail + raw, max_length)
        self.needs_input = len(out) < max_length
        return out


# kind: (a new reader, the bytes each part starts with). A file can hold several parts one after the other.
STREAMS = {'gz': (_Gunzip, b'\x1f\x8b'), 'bz2': (bz2.BZ2Decompressor, b'BZh'),
           'xz': (lambda: lzma.LZMADecompressor(memlimit=XZ_MEMLIMIT), b'\xfd7zXZ\x00'),
           'lzma': (lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=XZ_MEMLIMIT), b'\x5d\0\0')}


class _BadStream(Exception):
    """Compressed data that cannot be unpacked. at: where the piece of input begins that led to the error, or None when
    the data just ends too early."""

    def __init__(self, why, at=None):
        super().__init__(why)
        self.at = at


class _MoreData(Exception):
    """The compressed data is whole, but something else follows it."""


def _unpack(kind, src, size, fine=None, skip=0):
    """Unpacks from the start of src in pieces of at most `size`. A piece can be empty: the caller looks at the time
    and at Stop after each one, and data that unpacks to nothing takes time too. From the position `fine` on the input
    goes in byte by byte; the first `skip` bytes that come out are left out."""
    new, magic = STREAMS[kind]
    src.seek(0)
    d, raw, at = new(), b'', 0

    def take():
        left = 64 * 1024 if fine is None else fine - src.tell()
        return src.read(min(max(left, 1), 64 * 1024))
    while True:
        while d.eof:
            rest = d.unused_data.lstrip(b'\0')              # zeros between and after the parts are padding
            while len(rest) < len(magic):
                more = take()
                if not more:
                    break
                rest = (rest + more).lstrip(b'\0')
                yield b''
            if not rest:
                return
            if not rest.startswith(magic):
                raise _MoreData
            d, raw = new(), rest
            break
        else:
            raw = b''
        if d.needs_input and not raw:
            raw = take()
            if not raw:
                raise _BadStream('it ends early')
        if raw:
            at = src.tell() - len(raw)
        try:
            out = d.decompress(raw, min(4 * MB, skip) if skip else size)
        except lzma.LZMAError as e:
            if 'memory' in str(e).lower():
                raise
            raise _BadStream('it has errors', at) from e
        except (zlib.error, OSError) as e:
            raise _BadStream('it has errors', at) from e
        if skip:
            out, skip = b'', skip - len(out)
        yield out


def _stream_chunks(kind, src):
    """What a .gz, .bz2 or .xz file unpacks to, in pieces of at most 4 MB (some empty). When a reader meets an error
    (one wrong byte in the checksum at the end is enough) it drops everything it unpacked in that step, though other
    unpackers have already written it. So the step is done again in smaller ones, and only then given up."""
    got, fine = 0, None
    for size in (4 * MB, 4096, 1):
        try:
            for c in _unpack(kind, src, size, fine, got):
                got += len(c)
                yield c
            return
        except _BadStream as e:
            if e.at is None or size == 1:
                raise
            fine = e.at


def gz_stored_name(data):
    """The file name kept in the header of a .gz, without folders, or ''. Some unpackers give the file that name."""
    h = bytes(data[:70000])
    if len(h) < 10 or not h[3] & 8:
        return ''
    i = 10
    if h[3] & 4:
        i += 2 + int.from_bytes(h[10:12], 'little')
    end = h.find(b'\0', i, i + 1024)
    return h[i:end].decode('latin1').replace('\\', '/').rsplit('/', 1)[-1] if end > 0 else ''


class _Unpacked:
    """What a packed file unpacks to, as a file that is read from the front to the back: only the last 64 KB before the present place are
    kept. It ends early when the packed data is damaged (why) or at a limit (stopped). share: one byte in so many counts against
    what Ellis reads in one scan; most of a long tar is only passed over."""
    KEPT = 64 * KB

    def __init__(self, pieces, ctx, most=1 * GB):
        self.pieces, self.ctx, self.most, self.share = pieces, ctx, most, 1
        self.buf, self.start, self.pos, self.total = bytearray(), 0, 0, 0       # buf[0] is the byte at place `start`
        self.done, self.stopped, self.why = False, False, ''

    @property
    def cut(self):
        return self.stopped or bool(self.why)

    def _more(self):
        extra = min(self.pos - self.KEPT - self.start, len(self.buf))
        if extra > 0:
            del self.buf[:extra]
            self.start += extra
        if self.done:
            return False
        try:
            c = next(self.pieces, None)
        except lzma.LZMAError:
            c, self.why = None, f'needs more than {human(XZ_MEMLIMIT)} of memory to unpack, so it was not opened'
        except _MoreData:
            c, self.why = None, 'has other data after the compressed part, which was not checked'
        except _BadStream as e:
            c, self.why = None, f'compressed data is damaged ({e}), so not all of it could be checked'
        except Exception as e:
            c, self.why = None, f'compressed data could not be read ({e.__class__.__name__}), so not all of it was checked'
        if c is None:
            self.done = True
            return False
        self.buf += c
        self.total += len(c)
        self.ctx['budget'] -= len(c) // self.share
        self.done = self.stopped = self.total > self.most or bool(ctx_expired(self.ctx))
        return True

    def tell(self):
        return self.pos

    def seek(self, to, whence=0):
        if whence or to < self.start:
            raise OSError('this place was passed already')
        self.pos = to
        return to

    def read(self, n):
        while self.start + len(self.buf) < self.pos + n and self._more():
            pass
        at = self.pos - self.start
        got = bytes(memoryview(self.buf)[at:at + n]) if at < len(self.buf) else b''
        self.pos += len(got)
        return got

    def to_the_end(self):
        """The rest is only counted (whether the end is damaged, whether it unpacks to far too much)."""
        self.pos = max(self.pos, self.start + len(self.buf))
        while self._more():
            self.pos = self.start + len(self.buf)


def analyze_stream(r, data, kind, name, ctx, depth, path=None):
    csize = len(data)
    with open_shared(path) if path else io.BytesIO(bytes(data)) as src:
        out = _Unpacked(_stream_chunks(kind, src), ctx)
        is_tar = tar_header(out.read(512))
        out.seek(0)
        if is_tar:                                  # read to its end, however long: what comes first in it says nothing about the rest
            out.most, out.share = 4 * GB, 4
            analyze_tar(r, out, ctx, depth, packed=csize)
            head = b''
        else:
            head = out.read(64 * MB)
        out.to_the_end()
    if out.why:
        incomplete(r, out.why)
    if is_tar:
        _unpacked_size(r, kind, out.total, out.stopped, csize)
    else:
        analyze_unpacked(r, data, kind, name, head, out.total, out.stopped, csize, ctx, depth)


def analyze_zst(r, path, ctx, depth):
    """A single file packed as .zst. False: nothing of it could be unpacked."""
    import zstfile
    total, head, stopped, why, d = 0, bytearray(), False, '', None
    try:
        d = work_folder()
        with open_shared(path) as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            csize, pieces = len(m), zstfile.unpack(m, TAR_EXE, d, lambda: min(UNPACK_SECONDS, ctx['deadline'] - time.time()))
            try:
                for c in pieces:
                    if len(head) < 64 * MB:
                        head += c[:64 * MB - len(head)]
                    total += len(c)
                    ctx['budget'] -= len(c)
                    if total > 1 * GB or ctx_expired(ctx):
                        stopped = True
                        break
            except zstfile.Broken as e:
                why = str(e)
            finally:
                pieces.close()
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        why = e.__class__.__name__
    finally:
        if d:
            shutil.rmtree(d, ignore_errors=True)
    if not total:
        return False
    if why:
        incomplete(r, f'compressed data could not all be unpacked ({why}), so not all of it was checked')
    analyze_unpacked(r, b'', 'zst', r['name'], bytes(head), total, stopped or bool(why), csize, ctx, depth)
    return True


def _unpacked_size(r, kind, total, stopped, csize, had=0):
    if stopped and kind != 'zst' or stopped and total > had:
        incomplete(r, f'only the first {human(total)} was unpacked (time/size limit)')
    ratio = total / max(csize, 1)
    r['details']['archive'] = f'{human(csize)} packed -> {"more than " if stopped else ""}{human(total)}'
    if (stopped and ratio > 100) or (total > 500 * MB and ratio > 300):
        bomb(r, f'{kind} data expands {ratio:,.0f}x ({human(csize)} -> {"over " if stopped else ""}{human(total)})')


def analyze_unpacked(r, data, kind, name, head, total, stopped, csize, ctx, depth):
    """What came out of a single packed file: head is its beginning, total its whole size as far as it was unpacked."""
    _unpacked_size(r, kind, total, stopped, csize, len(head))
    inner = re.sub(r'\.(gz|tgz|bz2|tbz2?|xz|txz|lzma|tlz|zst|tzst)$', '', name, flags=re.I)
    if tar_header(head):
        analyze_tar(r, io.BytesIO(bytes(head)), ctx, depth, partial=stopped or total > len(head), packed=csize)
    elif head:
        names = [inner]
        stored = gz_stored_name(data) if kind == 'gz' else ''
        if ext_of(stored) != ext_of(inner) and ext_of(stored) in INTERESTING_EXT:
            as_stored = sniff(head, stored)
            # "invoice.gz" that some programs unpack to "invoice.bat" is checked as both. What is the same archive
            # under either name is opened once.
            if as_stored not in ARCHIVE or as_stored != sniff(head, inner):
                names.append(stored)
        subs = []
        for n in names:
            sub = new_result(r['path'] + '!' + os.path.basename(n), total)
            if total == len(head):
                listed_hash(sub, head)
            analyze_blob(sub, n, head, ctx, depth + 1, size=total)
            finalize(sub)
            subs.append(sub)
        merge_members(r, [worst_of(subs)])


def tar_file(ti):
    """Does this entry of a tar unpack as a file? One of a type nobody knows does, too."""
    return ti.isfile() or ti.type not in tarfile.SUPPORTED_TYPES


_CAN_HIDE_CODE = {'php', 'rb', 'pl', 'ts', 'mts', 'cts', 'pth', 'ipynb'} | _TEMPLATE_EXT


def _nothing_to_check(name, data):
    """The quick look at a small file in an archive whose name says nothing special: is it what it seems to be, without a word of a
    shell or tool of Windows, and no code that can hide one? Then none of the rules would find anything in it."""
    if ext_of(name) in INTERESTING_EXT | _CAN_HIDE_CODE or sniff(data, name) != 'other' or _names_a_shell(data):
        return False
    import modelcode
    import openers
    import unixcode
    if unixcode.is_script(ext_of(name), data) or openers.wanted(name, data) or unixcode.may_hand(data[:MB]):    # (rated by unix_script and others)
        return False
    return name.replace('\\', '/').rpartition('/')[2].lower() not in modelcode.TEMPLATE_FILES


_IN_HUNDREDS = {'js', 'mjs', 'py', 'pyw', 'jar'} | SCRIPT_MORE         # the scripts that harmless packages have hundreds of
# words that start something, in lower case (searched one by one: far quicker than one pattern of them all)
_START_WORDS = tuple(x.encode() for x in ('child_process os.system subprocess popen fromcharcode b64decode wscript activexobject /dev/tcp urlretrieve '
                                          'os.execute api.telegram /webhooks/').split())
_START_CALLS = ((b'eval', re.compile(rb'(?<![.\w])eval\s?\(')), (b'exec', re.compile(rb'(?<![.\w])exec(?:file)?\s?\(')),
                (b'new func', re.compile(rb'new function\s?\(')), (b'atob(', re.compile(rb'\batob\(')))


def _starts_something(low):
    """Does this text (bytes in lower case) name a shell, or a way to start something?"""
    return any(w in low for w in _START_WORDS) or any(w in low and rx.search(low) for w, rx in _START_CALLS) or _names_a_shell(low)


# Files that are counted together, see _Room. The scripts that harmless packages have thousands of each have a place of their own
_ROOM_OF = {**{x: 'program' for x in EXEC}, **{x: 'script' for x in SCRIPT}, 'js': 'js', 'mjs': 'js', 'cjs': 'js', 'py': 'py', 'pyw': 'py',
            'lua': 'lua', 'jar': 'jar', 'au3': 'auto', 'ahk': 'auto'}


ROOM_TIME = 48                          # of the 90 seconds of new_ctx


class _Room:
    """How many programs, scripts and documents of one archive go through all the rules: 400 of each kind, and more while they are small.
    (Of each kind: thousands of harmless .js in front must not use up the room of the one .ps1.) Scripts beyond that are read at least.
    Those of Windows' own kinds and of AutoIt and AutoHotkey, which are rare in archives, go through all the rules as well, and so do
    those in JavaScript, Python and Lua that start something. (Asked of the others too, that question missed almost half of the harmful.)
    While more than half of the time for the whole scan is left, five times as much of a kind goes through all the rules. Not later:
    in a tar the files come in its own order, and filler of two kinds must not use up the time of what follows."""
    def __init__(self, most=400, ctx=None):
        self.most, self.kinds, self.ctx = most, {}, ctx

    def _of(self, name):
        return self.kinds.setdefault(_ROOM_OF.get(ext_of(name), ''), [0, 0, 0, 0])       # opened, their size, looked at, their size

    def take(self, size, name=''):
        k = self._of(name)
        if k[0] >= 4000 or k[0] >= self.most and k[1] + size > 8 * MB:
            if not self.ctx or self.ctx['deadline'] - time.time() < ROOM_TIME or k[0] >= 20000 or k[1] + size > 40 * MB:
                return False
        k[0], k[1] = k[0] + 1, k[1] + size
        return True

    def may_look(self, name, size):
        k = self._of(name)
        return size <= 512 * KB and ext_of(name) in SCRIPT | SCRIPT_MORE and k[2] < 1000 and k[3] < 8 * MB

    def starts_something(self, name, data):
        k = self._of(name)
        if _ROOM_OF.get(ext_of(name)) not in ('script', 'auto') and not _starts_something(bytes(data).lower()):
            return False
        k[2], k[3] = k[2] + 1, k[3] + len(data)
        return True


def put_together(r, files, notes, members, locked=0):
    """Rates how an archive that is not a zip file is put together (wrapping.py). files: [(name, hidden)], notes: {name: text}."""
    import wrapping
    if len(files) < 2000:
        r['chain'] = wrapping.depth(files, members)
        for pts, why in wrapping.signs(r.get('name') or '', files, lambda x: notes.get(x, ''), members, locked) + wrapping.chain(r['chain']):
            add(r, pts, why)


def is_note(name, size):
    return size <= 64 * KB and ext_of(name) in ('txt', 'nfo')


def analyze_tar(r, fobj, ctx, depth, partial=False, packed=1):
    members, declared, n, skipped, looked, room = [], 0, 0, 0, 0, _Room(ctx=ctx)
    files, notes = [], {}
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
                if tar_file(ti) and len(files) < 2000:
                    files.append((ti.name, False))
                name_checks(r, ti.name, 'inside archive: ')
                if '..' in ti.name.split('/') or ti.name.startswith('/'):
                    add(r, 20, f'entry "{ti.name[:60]}" would be written outside the extraction folder')
                if ti.issym() or ti.islnk():
                    if ti.linkname.startswith('/') or '..' in ti.linkname:
                        add(r, 15, 'contains links pointing outside the extraction folder')
                f, head, named = None, b'', ext_of(ti.name) in INTERESTING_EXT
                small = False
                if tar_file(ti) and not named and ti.size >= 12:
                    f = tf.extractfile(ti)              # a harmless name: a small file gets a quick look, of a large one the start
                    head = f.read(2 * MB if ti.size <= 2 * MB else 20) if f else b''
                    if is_note(ti.name, ti.size) and len(notes) < 50:
                        notes[ti.name] = get_text(head, 64 * KB, True)
                    named = is_program_start(head)
                    if not named and 0 < len(head) == ti.size:
                        ctx['budget'] -= ti.size
                        small = named = not _nothing_to_check(ti.name, head)
                if tar_file(ti) and small and looked < 2000:
                    looked += 1
                    sub = new_result(r['path'] + '!' + ti.name, ti.size)
                    listed_hash(sub, head)
                    analyze_blob(sub, ti.name, head, ctx, depth + 1, size=ti.size)
                    finalize(sub)
                    members.append(sub)
                elif tar_file(ti) and named:
                    full = small or not room.take(ti.size, ti.name)
                    if full and (small or not room.may_look(ti.name, ti.size)):
                        skipped += 1
                        continue
                    f = f or tf.extractfile(ti)
                    if f:
                        data = head + f.read(read_most(ti.name, ti.size, depth, ctx) - len(head))
                        ctx['budget'] -= len(data)
                        if full and not room.starts_something(ti.name, data):
                            skipped += 1
                            continue
                        sub = new_result(r['path'] + '!' + ti.name, ti.size)
                        if len(data) >= ti.size:
                            listed_hash(sub, data)
                        analyze_blob(sub, ti.name, data, ctx, depth + 1, size=ti.size)
                        finalize(sub)
                        members.append(sub)
            else:
                # tarfile stops without an error at a damaged block; other unpackers skip it and carry on, so
                # whatever follows was not checked.
                if not partial and not getattr(fobj, 'cut', False):
                    fobj.seek(tf.offset)
                    if fobj.read(1 * MB).strip(b'\0'):
                        incomplete(r, 'the tar archive has more data after a damaged block, which was not checked')
    except Exception as e:
        if not partial and not getattr(fobj, 'cut', False):
            add(r, 6, f'tar archive is damaged ({e.__class__.__name__})')
            _incomplete(r, 'the tar archive is damaged, so not all of it was checked')
    if skipped:
        incomplete(r, f'{skipped:,} more programs or scripts inside were not opened (too many)')
    if declared > 20 * GB and declared > 200 * packed:       # packed: the size of the file it came in
        bomb(r, f'tar archive declares {human(declared)} of contents')
    r['details']['entries'] = f'{n:,}'
    if not partial:
        put_together(r, files, notes, members)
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
SFX_SIGS = ((b"7z\xbc\xaf'\x1c", '7z'), (b'Rar!\x1a\x07', 'rar'), (b'MSCF', 'cab'))     # (Windows does not care what follows)
# The same marks with the start of the header that must follow, to find an archive in the middle of other bytes: programs
# that unpack archives hold the bare marks too.
ARCHIVE_STARTS = (('7z', re.compile(rb"7z\xbc\xaf'\x1c\x00[\x01-\x09]")),
                  ('rar', re.compile(rb'Rar!\x1a\x07(?:\x00..\x73|\x01\x00.{4}(?:[\x01-\x7f]|[\x80-\xff][\x01-\x7f])[\x01\x04])', re.S)),
                  ('cab', re.compile(rb'MSCF.{20}\x03\x01', re.S)))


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
        for i in range(min(nsec, SECTIONS_MAX)):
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


def chromium_library(names, size):
    """The same engine as a library that apps and games bring along: CEF (libcef.dll) or Qt's (Qt6WebEngineCore.dll)."""
    if size >= ELECTRON_MIN and (sum(n.startswith(b'cef_') for n in names) >= 150 and {b'cef_initialize', b'cef_execute_process'} <= set(names) or
                                 sum(b'QWebEngine' in n for n in names) >= 300):
        return 'Chromium'
    return ''


# What every browser can do, and says in its texts. In the library of one, and in an Electron program, it says nothing about the app.
BROWSER_NORMAL = ('can change its own privileges', 'can write code into other running programs', 'can decrypt passwords Windows has saved', 'checks whether it is being watched', 'can record keystrokes',
                  'can take screenshots and read the clipboard', 'mentions browser password/cookie databases', 'contains commands to start itself automatically')


def dotnet_bundle(m, end_img, manifest=None):
    """The files of a .NET single-file app ([(name, offset, size, compressed_size, type)]), or None. The program part
    is Microsoft's .NET host (with the runtime built in) and the app's own files follow it. Valid only if the
    manifest is consistent: every file lies after the host and inside this file. manifest: a list that gets where the
    manifest starts and ends."""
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
        if manifest is not None:
            manifest += [hdr, o]
        return out
    except (struct.error, IndexError, ValueError):
        return None


def ole_big_streams(b, limit=8, starts=b'', missed=None, small=False, want=None, name='', at=None, split=False):
    """The contents of the larger streams (4 KB and up) in a Compound File (.msi, old Office), up to `limit` of them;
    only those that begin with `starts`. missed: a list that gets the size of every such stream that was not read.
    small: the streams under 4 KB as well; those are kept together in one stream of their own (the "mini stream").
    want: a function that is given a stream's name and first bytes and says whether to read it.
    at: a list that gets the list of entries first, and then the number of the entry each stream belongs to.
    name (lower case): only the streams with that name, small ones as well; one that is cut short counts as not read.
    split: only the streams that do not lie in the file in one piece.
    A minimal reader: it follows the sector chains as Windows does, so a stream split across the file is read whole. A
    chain that ends before the size is reached goes on with the next sector of the file; one that comes back to a sector it
    already had only repeats itself from there on, and ends. After as much as the size of the file
    (four times that for split) no more streams are read, so entries that share sectors cannot fill the memory."""
    out, total, mini, mini_fat, jumps, mini_split = [], 0, b'', (), [], False
    if name:
        small, want = True, lambda n, head: n.lower() == name
    try:
        if b[:8] != b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            return out
        ssz = 1 << struct.unpack_from('<H', b, 30)[0]
        if ssz not in (512, 4096):
            return out
        n_fat, dir_start = struct.unpack_from('<I', b, 44)[0], struct.unpack_from('<I', b, 48)[0]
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

        def chain(start, size_cap, size=0, again=False):          # (again: in the area for small streams the place counts)
            data, cur, been = [], start, set()
            while cur < len(fat) and (cur not in been or again and len(data) * ssz < size and len(data) < n_sec):
                data.append(bytes(b[sec(cur):sec(cur) + ssz]))
                been.add(cur)
                if len(data) * ssz >= size_cap:
                    break
                after = cur + 1 if fat[cur] == 0xFFFFFFFE and len(data) * ssz < size else fat[cur]
                if after != cur + 1 and after < 0xFFFFFFFA or after != fat[cur]:
                    jumps.append(cur)
                cur = after
            return b''.join(data)[:size_cap]

        def mini_chain(start, size):
            data, cur, been = [], start, set()
            while cur < len(mini_fat) and cur not in been and len(data) * 64 < size:
                data.append(mini[cur * 64:cur * 64 + 64])
                been.add(cur)
                after = cur + 1 if mini_fat[cur] == 0xFFFFFFFE and len(data) * 64 < size else mini_fat[cur]
                if mini_split or after != cur + 1 and after < 0xFFFFFFFA or after != mini_fat[cur]:
                    jumps.append(cur)
                cur = after
            return b''.join(data)[:size]
        dirdata = chain(dir_start, 64 * MB)
        if at is not None:
            at.append(dirdata)
        if small and len(dirdata) >= 128:                     # the first entry says where the mini stream is
            del jumps[:]
            mini = chain(struct.unpack_from('<I', dirdata, 116)[0], len(b), struct.unpack_from('<I', dirdata, 120)[0], True)
            mini_split = bool(jumps)
            table = chain(struct.unpack_from('<I', b, 60)[0], len(mini) // 16 + ssz)
            mini_fat = struct.unpack(f'<{len(table) // 4}I', table[:len(table) & ~3])
        for i in range(0, len(dirdata) - 127, 128):
            ent = dirdata[i:i + 128]
            if ent[66] != 2:                                  # streams only
                continue
            start, size = struct.unpack_from('<I', ent, 116)[0], struct.unpack_from('<I' if ssz == 512 else '<Q', ent, 120)[0]
            read = chain
            if size < 4096:                                   # (the header has a field for this limit; Windows does not look at it)
                read = mini_chain
                if not size or start >= len(mini_fat) or mini[start * 64:start * 64 + len(starts)] != starts:
                    continue
            elif start >= len(fat) or bytes(b[sec(start):sec(start) + len(starts)]) != starts:
                continue
            if want and not want(ent[:max(0, struct.unpack_from('<H', ent, 64)[0] - 2)].decode('utf-16-le', 'replace'),
                                 mini[start * 64:start * 64 + min(size, 64)] if read is mini_chain else bytes(b[sec(start):sec(start) + min(size, 512)])):
                continue
            if len(out) >= limit or total > (4 if split else 1) * len(b):
                if missed is None:
                    break
                missed.append(size)
                continue
            del jumps[:]
            got = mini_chain(start, size) if size < 4096 else chain(start, size, size)
            if split and not jumps:
                continue
            total += len(got)                                 # (also what is cut short: thousands of entries can share a chain)
            if missed is not None and len(got) < size and (name or size > 512 * MB):
                missed.append(size)
                if name:
                    continue
            out.append(got)
            if at is not None:
                at.append(i // 128)
    except (struct.error, IndexError):
        pass
    return out


def _scan_carved(r, blob, kind, label, ctx, depth):
    """Scans an archive found inside another file (a self-extractor's payload, an installer's cabinet) with tar.exe,
    from a temporary copy that is deleted straight after. Returns the finished sub-result, or None."""
    sub = new_result(r['path'] + '!' + label, len(blob))
    sub['name'] = label
    sub['kind'] = kind
    if not _from_copy(sub, blob, kind, ctx, depth + 1):
        return None
    finalize(sub)
    return sub


def _from_copy(r, blob, kind, ctx, depth):
    """Opens an archive that is only in memory, from a temporary copy. False: not possible here."""
    if depth > MAX_NEST or not TAR_EXE or not os.path.isfile(TAR_EXE) or ctx_expired(ctx):
        return False
    d = work_folder()
    try:
        tmp = os.path.join(d, 'payload.' + kind)
        with open(tmp, 'wb') as f:
            f.write(blob)
        if kind == 'cab':
            analyze_cab(r, tmp, ctx, depth, own=True)
        else:
            analyze_libarchive(r, tmp, kind, ctx, depth)
        return True
    finally:
        shutil.rmtree(d, ignore_errors=True)


BUNDLE_FILES = 2000             # Proton Drive brings 669 along. The time limit of a file holds as well


def dotnet_bundle_members(r, data, files, ctx, depth):
    """Checks the files packed in a .NET single-file app (compressed ones are inflated in memory)."""
    def looks_wrong(f):                 # a program, a shortcut or an archive under a harmless name
        _, off, sz, csz, _ = f
        try:
            raw = bytes(data[off:off + min(csz or sz, 4 * KB)])
            head = zlib.decompressobj(-15).decompress(raw, 64) if csz else raw[:64]
        except zlib.error:
            return True                 # opening it says that it is damaged
        return is_program_start(head) or head.startswith((b'PK\x03\x04',) + tuple(sig for sig, _ in SFX_SIGS))
    members, todo = [], [f for f in files if f[4] in (1, 2) or ext_of(f[0]) in INTERESTING_EXT or looks_wrong(f)]
    if len(todo) > BUNDLE_FILES:
        incomplete(r, f'{len(todo) - BUNDLE_FILES:,} files bundled in this app were not checked (limit of {BUNDLE_FILES:,})')
    for k, (name, off, sz, csz, typ) in enumerate(todo[:BUNDLE_FILES]):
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
        if len(blob) >= sz:
            listed_hash(sub, blob)
        try:
            analyze_blob(sub, name, blob, ctx, depth + 1, size=sz)
        except Exception as e:
            sub['error'] = str(e)[:100]
        finalize(sub)
        members.append(sub)
    merge_members(r, members)


# What compiled Python code calls, by name. A name that is looked up while the program runs stands among its texts instead.
_PY_RUN = {'exec', 'eval', 'FunctionType', 'exec_module'}
_PY_UNDO = {'b64decode', 'b85decode', 'a85decode', 'b32decode', 'unhexlify', 'fromhex', 'decompress', 'decrypt', 'loads'}
_PY_FETCH = {'urlopen', 'urlretrieve', 'requests', 'httpx', 'URLDownloadToFileW', 'URLDownloadToFileA'}
_PY_START = {'startfile', 'Popen', 'system', 'check_call', 'check_output', 'CreateProcessW', 'CreateProcessA', 'ShellExecuteW',
             'ShellExecuteA', 'ShellExecuteExW', 'WinExec'}
_PY_PROG = re.compile(r'https?://[^\s"\'<>]{1,300}\.(?:exe|scr|bat|cmd|ps1|vbs|msi|hta|dll)(?:[?#]\S{0,200})?\Z', re.I)
_PY_LOCKED = re.compile(r'(?:pyarmor_runtime|pytransform)(?:_|\.|\Z)')
_PY_SEEN = collections.OrderedDict()            # fingerprint of a module's code: what was found in it (speed only)


def python_code(raw, version, name, ctx):
    """What the compiled code of one Python module gives away -> [(points, text, hard)]. Raises pypack.Bad for code that
    can't be read. Most programs bring the same few hundred modules of Python itself, so these are remembered."""
    key = (hashlib.sha256(raw).digest(), version, RULES_REV, len(IOCS['strings']), len(IOCS['domains']))
    known = _PY_SEEN.get(key)
    if known:
        return known
    parts = pypack.read_code(raw, version).parts()
    sub = new_result(name + '.py')
    words, packed, prog = set(), False, False
    for c, texts in parts:
        words.update(c.names)
        for x in texts:
            if isinstance(x, str) and len(x) < 24:
                words.add(x)
            packed = packed or pypack.is_packed_text(x)
            prog = prog or isinstance(x, str) and bool(_PY_PROG.match(x))
    if packed and words & _PY_RUN and words & _PY_UNDO:
        add(sub, 25, 'unpacks hidden code and runs it')
    if prog and words & _PY_FETCH and (words & _PY_START or 'subprocess' in words and words & {'run', 'call'}):
        add(sub, 20, 'downloads a program and starts it')
    import pycode
    for pts, why in pycode.signs(parts):
        add(sub, pts, why)
    if '__pyarmor__' in words:
        add(sub, 5, 'its code is encrypted (PyArmor), so it could not be checked')
        _incomplete(sub, 'its code is encrypted')
    t = pypack.as_text(parts).lower()
    for i in range(0, max(1, len(t)), 4 * MB - 8 * KB):
        analyze_script_text(sub, t[i:i + 4 * MB], ctx=ctx)
    # (a picture kept in the code as text is everyday; hidden code that is also run was looked for above)
    found = [x for x in sub['reasons'] if x[1] != 'heavily disguised code (large hidden base64 block)'], sub['incomplete']
    if not out_of_time(ctx):
        _PY_SEEN[key] = found
        while len(_PY_SEEN) > 6000:
            _PY_SEEN.popitem(last=False)
    return found


# The setups of Ellis up to 1.6.1 were made with PyInstaller. They are full of the very words that Ellis looks for, and they
# never change any more: {size: SHA-256, as published on GitHub}
OWN_OLD_SETUPS = {
    49246509: 'ba75737eee7b3f16f387a4a3d0b491199ec8c839057d138881a32d11d1eceeb9',      # 1.1.0
    49268938: '8774f86f80854a173a16a45691075e81b54094ead4dd66a3eac3bfdb0a306dc9',      # 1.1.1
    49271608: 'e18dfca805bb9c49665187f2a9be39dbb11aa340da2c0139c7009cab57ce2360',      # 1.1.2
    49274759: '191ce1dedc595b5989f3032b4304ce28315fcc259f1629d4777a0145eeed659a',      # 1.1.3
    49281906: '58589d804c716b53aefcd10f05ef36e7608b48f3cc920d2df4ed5ea51a041f3c',      # 1.2.0
    49285308: '0edda89487fcd04e5841defe0b4f88c5c7f6f2bb077237ffbf78fb2c28502fc6',      # 1.2.1
    49286186: '68b01b9db7feb401558e172014f404c896bf29ee98cb69533e84c82ef47873b3',      # 1.2.2
    50699005: '1a0cde714a80c911e96c6134aefd3db8f2e2846c69f4d1ad5bf55cdd917bea7d',      # 1.3.0
    50815710: '62a6f9d4749d28a844973f55efc970de09f19075c9034178c6fc30ea23b09326',      # 1.4.0
    50816534: '3b9f2bd13563a9736f766401002b25d3176f5b897e7088ef214ff08bb6d6fde7',      # 1.4.1
    50823448: 'd4f6932ca0de1bb6ba61ffa9ef7eaabbdb6932a98fb6e2b2648dfe135a2568fa',      # 1.4.2
    50828708: '5fbada46dadab8c83b7ad889e427a7f75c8539a13a5e6c3b0586aa2a3cd5dd0c',      # 1.4.3
    50851369: 'd915252c904082901d0ae33a8ed65aeaa399ee72dde12d79f09a5603d0b32c7e',      # 1.5.0
    50854734: 'ecde28e3b022581dd689869ef06a716759df35832417457781fc267d54961c28',      # 1.5.1
    51860668: 'c36d4be822e79401f2823d1d04a145c12a509c844dfd03f7a5b9b2d60795d17b',      # 1.5.2
    54187092: '45cc9762dd2eb2793b49146392e728eee08a65c3c28bbe2fb4bb51e07e7821a4',      # 1.6.0
    54065467: '94d17f45f9b611906afea739002f7ac4cb70308b080d1c2b98f88c16e09a7e15',      # 1.6.1
}


def python_package(r, data, lo, hi, ctx, depth):
    """Looks inside a program that PyInstaller packed: its Python code, and the programs and files that it brings along.
    -> (finished results, [(start, end)] that was opened). Nothing is unpacked to disk or run."""
    try:
        k = pypack.find_package(data, lo, hi)
    except (pypack.Bad, struct.error):
        r.setdefault('packed_unread', []).append('the Python program packed in this file could not be opened, so it was not checked')
        return [], []
    if not k:
        return [], []
    r['details'].setdefault('installer', 'Python program packed with PyInstaller')
    if len(data) in OWN_OLD_SETUPS and hashlib.sha256(data).hexdigest() == OWN_OLD_SETUPS[len(data)]:
        r['details']['installer'] = 'an earlier version of Ellis, as published'
        r['python_read'] = True
        return [], [(k.start, k.end)]
    subs, code, files, unread, late = [], [], [], [], 0
    for e in k.entries:
        kind, name = e[0], e[1]
        if kind in 'smM':
            code.append((name, e, None))
        elif kind in 'zZ':
            if e[4] > min(256 * MB, max(0, ctx['budget'])) or depth >= MAX_NEST:
                unread.append(name)
                continue
            try:
                blob, whole = pypack.content(data, e, e[4] + 1)
                ctx['budget'] -= len(blob)
                rows = pypack.modules(blob, k.version)
            except (pypack.Bad, struct.error):
                unread.append(name)
                continue
            if not whole:
                unread.append(name)
            code += [(n, (at, size), blob) for n, at, size in rows]
        elif kind not in 'od':                  # (options for the starter; names of files in another program)
            files.append(e)
    # What everybody uses comes last: should the time run out, it is not the program's own code that was left out.
    std = sys.stdlib_module_names
    code.sort(key=lambda c: (c[2] is not None, c[0].split('.')[0] in std))
    names = {c[0].split('.')[0] for c in code}
    for n, (name, e, blob) in enumerate(code):
        if ctx_expired(ctx):
            late += len(code) - n
            break
        try:
            if blob is None:
                raw, whole = pypack.content(data, e, pypack.CODE_MAX)
            else:
                raw, whole = pypack.unpack(blob[e[0]:e[0] + e[1]], pypack.CODE_MAX)
            ctx['budget'] -= len(raw)
            if not raw and whole:               # a folder of modules without code of its own
                continue
            found, gap = python_code(raw, k.version, name, ctx) if whole else ([], True)
        except (pypack.Bad, struct.error):
            found, gap = [], True
        if gap:
            unread.append(name)
        if found:
            sub = new_result(r['path'] + '!' + name + '.py', len(raw))
            sub['name'], sub['kind'], sub['reasons'] = name.rsplit('.', 1)[-1] + '.py', 'script', list(found)
            finalize(sub)
            subs.append(sub)
    if any(_PY_LOCKED.match(n) for n in names) and not any('PyArmor' in t for s in subs for _, t, _ in s['reasons']):
        unread.append('PyArmor')
    todo = []
    for e in files:
        try:
            head, _ = pypack.content(data, e, 64) if e[5] else (bytes(data[e[2]:e[2] + min(64, e[3])]), True)
        except pypack.Bad:
            unread.append(e[1])
            continue
        if ext_of(e[1]) in INTERESTING_EXT or is_program_start(head) or head.startswith((b'PK\x03\x04',) + tuple(s for s, _ in SFX_SIGS)):
            todo.append(e)
    for n, e in enumerate(todo):
        if ctx_expired(ctx) or depth >= MAX_NEST or n >= 300:
            late += len(todo) - n
            break
        try:
            blob, whole = pypack.content(data, e, 64 * MB)
        except pypack.Bad:
            unread.append(e[1])
            continue
        ctx['budget'] -= len(blob)
        size = len(blob) if whole else max(e[4], len(blob) + 1)
        sub = new_result(r['path'] + '!' + e[1], size)
        sub['name'] = os.path.basename(e[1].replace('\\', '/'))
        if whole:
            listed_hash(sub, blob)
        try:
            analyze_blob(sub, sub['name'], blob, ctx, depth + 1, size=size)
        except Exception as x:
            sub['error'] = str(x)[:100]
        finalize(sub)
        subs.append(sub)
    if late:
        incomplete(r, f'{late:,} Python modules or files packed in this program were not checked (time/size limit)')
    if unread:
        r.setdefault('packed_unread', []).append(
            f'{len(unread):,} of {len(k.entries) + len(code):,} parts of this Python program could not be read ("{unread[0][:60]}")')
    # The list has to name everything there is: what lies between the files was put there by something else.
    gaps = [(a, b) for a, b in _gaps([(e[2], e[2] + e[3]) for e in k.entries] + [(k.list_at, k.end)], k.start, k.end)
            if b - a > 64 and not _blank(data, a, b)]
    if gaps:
        incomplete(r, f"{human(sum(b - a for a, b in gaps))} of data in this Python program is not in its own list of files, so it was not checked")
    r['python_read'] = not (late or unread or gaps)
    return subs, [(k.start, k.end)]


def _only_a_starter(r, data, subs, ranges, end):
    """A program that PyInstaller packed is a starter, the same in thousands of programs, with a package behind it. When
    the starter is PyInstaller's own, byte for byte, everything behind it was read, and nothing in there looks like
    harm, then what the starter looks like says nothing about this program: the points for that are taken back. The same
    when a part of it is Suspicious: that speaks for itself, and the starter must not make it High."""
    if not r.pop('python_read', False) or r['incomplete'] or r.get('packed_unread') or len(ranges) != 1 or ranges[0][0] - end > 512:
        return
    worst = max((m['score'] for m in subs), default=0)
    if not (worst < 12 or 23 <= worst < 45) or any(m['incomplete'] and not m.get('only_cut') or m['error'] or m['known_malware'] or m['bomb'] for m in subs):
        return
    tail = len(data) - ranges[0][1]
    pe = struct.unpack_from('<I', data, 0x3c)[0] + 24
    at, size = struct.unpack_from('<II', data, pe + (112 if data[pe:pe + 2] == b'\x0b\x02' else 96) + 32)
    if tail and not (size and 0 <= at - ranges[0][1] <= 8 and at + size == len(data) and not cert_table_extra(data, at, size)):
        return
    which = pypack.STARTERS.get(pypack.starter_id(data))
    if not which:
        return
    r['reasons'] = [x for x in r['reasons'] if x[2] or not x[1].startswith(('Aegis model: ', 'carries '))]
    if 'Aegis' in r['details']:
        r['details']['Aegis'] += f' (not counted: that is about the starter, which is PyInstaller\'s own ({which}); what it starts was checked)'


def _archive_end(data, i, kind, end):
    """Where the archive that starts at i ends (`end` when its start doesn't say), or 0 if it isn't really one."""
    h = bytes(data[i:min(i + 4 * KB, end)])
    try:
        if kind == '7z':
            if h[6] == 0 and zlib.crc32(h[12:32]) == struct.unpack_from('<I', h, 8)[0]:
                return min(end, i + 32 + sum(struct.unpack_from('<QQ', h, 12)))
        elif kind == 'cab':
            size, _, at = struct.unpack_from('<III', h, 8)
            if 36 <= at < size and h[24:26] == b'\x03\x01':
                return min(end, i + size)
        elif h[6:8] == b'\x01\x00':                         # RAR 5: checksum, length of the first block, the block
            n, p, shift = 0, 12, 0
            while True:
                n |= (h[p] & 0x7f) << shift
                p, shift = p + 1, shift + 7
                if h[p - 1] < 0x80 or shift > 14:
                    break
            if n and zlib.crc32(h[12:p + n]) == struct.unpack_from('<I', h, 8)[0]:
                return end
        elif h[6] == 0:                                     # RAR 4
            crc, typ, _, n = struct.unpack_from('<HBHH', h, 7)
            if typ == 0x73 and n >= 7 and zlib.crc32(h[9:7 + n]) & 0xffff == crc:
                return end
    except (struct.error, IndexError):
        pass
    return 0


GLUED_MAX = 32                  # archives opened in what follows one program
GLUED_SECONDS = 20.0            # for all of them after the first: a setup can hold the same app three times over


def glued_archives(data, lo, hi, resources=False):
    """The 7z, RAR and CAB archives between lo and hi, in the order they lie there -> ([(start, end, kind)], True if
    there are more than are listed). An archive stored inside another one is not listed on its own.
    resources: lo to hi is a part of the program itself, so only cabinets with a sound header are listed."""
    found, more = [], False
    for sig, kind in SFX_SIGS[-1:] if resources else SFX_SIGS:
        i, tries, mine = data.find(sig, lo, hi), 0, 0
        while i >= 0:
            tries += 1
            if tries > 20000 or mine >= (3 if kind == 'rar' else GLUED_MAX):
                more = more or kind != 'rar' or tries > 20000       # (a RAR's end is not known: the first one covers the rest)
                break
            end = _archive_end(data, i, kind, hi)
            # right behind the program: opened even if it looks damaged (the four letters of a cabinet alone say too little)
            if end or not mine and not resources and i < lo + 1 * MB and (kind != 'cab' or data[i + 4:i + 8] == bytes(4)):
                found.append((i, end or hi, kind))
                mine += 1
            i = data.find(sig, max(end, i + 1) if kind != 'rar' else i + 1, hi)
    out, covered = [], lo
    for i, end, kind in sorted(found):
        if i >= covered:
            out.append((i, end, kind))
            if kind != 'rar' and _archive_end(data, i, kind, hi):
                covered = end
    return out[:GLUED_MAX], more or len(out) > GLUED_MAX


def _zip_ranges(raw):
    """Where the entries of a zip lie in the file it is glued to: [(start, end)]."""
    try:
        if zip_entry_count(raw)[0] > 100000:
            return []
        with zipfile.ZipFile(raw) as zf:
            return [(z.header_offset, z.header_offset + 30 + len(z.filename) + z.compress_size) for z in zf.infolist()] \
                + [(zf.start_dir, raw.seek(0, 2))]
    except Exception:
        return []


def _gaps(ranges, lo, hi):
    """The parts of lo..hi that no range covers."""
    out = []
    for a, b in sorted(ranges):
        if min(a, hi) > lo:
            out.append((lo, min(a, hi)))
        lo = max(lo, b)
    return out + ([(lo, hi)] if hi > lo else [])


UNOPENED = 'the files packed in this installer could not be opened from here, so they were not checked'


def resource_part(m):
    """(start, end) of the section that holds a program's resources, or (0, 0)."""
    try:
        e = struct.unpack_from('<I', m, 0x3c)[0]
        nsec, optsz = struct.unpack_from('<H', m, e + 6)[0], struct.unpack_from('<H', m, e + 20)[0]
        dirs = e + 24 + (112 if bytes(m[e + 24:e + 26]) == b'\x0b\x02' else 96)
        rva = struct.unpack_from('<I', m, dirs + 2 * 8)[0] if struct.unpack_from('<I', m, dirs - 4)[0] > 2 else 0
        for i in range(min(nsec, SECTIONS_MAX) if rva else 0):
            vs, va, raw, at = struct.unpack_from('<IIII', m, e + 24 + optsz + 40 * i + 8)
            if va <= rva < va + max(vs, raw):
                at = file_place(at, struct.unpack_from('<I', m, e + 56)[0])
                return min(at, len(m)), min(at + raw, len(m))
    except struct.error:
        pass
    return 0, 0


def open_glued(r, data, lo, hi, ctx, depth, resources=False):
    """Opens the archives that lie between lo and hi, behind a program -> (finished results, [(start, end)] that was
    opened). resources: the cabinets among the program's own resources instead. The setups that Windows' IExpress makes
    keep their files there; so do some ordinary programs, so one that can't be opened is only said, without points, and
    what is merely odd in one adds nothing."""
    subs, ranges = [], []
    archives, more = glued_archives(data, lo, hi, resources)
    if more:
        incomplete(r, 'not every archive packed in this installer was opened (limit)')
    whole = until = ctx['deadline']
    for n, (i, end, k) in enumerate(archives, 1):
        r['details'].setdefault('installer', 'has a CAB archive built in' if resources else f'self-extracting {k.upper()} archive')
        if n == 2:
            until = min(whole, time.time() + GLUED_SECONDS)
        try:
            ctx['deadline'] = until
            sub = _scan_carved(r, data[i:end], k, ('built-in' if resources else 'appended') + f' {k.upper()} archive' + (f' {n}' if n > 1 else ''), ctx, depth)
        finally:
            ctx['deadline'] = whole
        if sub is None:
            if n > 1 or resources:
                r.setdefault('packed_unread', []).append(UNOPENED)
            else:
                incomplete(r, UNOPENED)
            continue
        if n > 1 or i >= lo + 1 * MB or resources:
            # Ordinary setups carry several archives, and some of a kind tar.exe can't read. That alone is no sign of
            # anything, so past the one right behind the program it is only said (see finalize), without points.
            gap = sub['details'].get('not checked', '')
            if sub['incomplete'] or sub['error']:
                r.setdefault('packed_unread', []).append(f'could not check all of "{sub["name"]}"')
                sub['incomplete'], sub['error'] = False, ''
            if sub['details'].get('entries') in ('0', '0+') and gap.endswith('contents were not checked'):
                continue
            if resources and _shares(sub):              # odd at most: Windows' own driver helper keeps an old setup there
                continue
        subs.append(sub)
        if sub['details'].get('entries', '0') not in ('0', '0+'):
            ranges.append((i, end))
    if resources:
        return subs, ranges
    i = data.find(b'PK\x03\x04', lo, hi)
    # Four letters are met by chance now and then in packed data, so the rest of the zip has to be there as well.
    if i >= 0 and (zip_end_record(data) or i < lo + 1 * MB and i + 30 <= hi and data[i + 4] < 64 and data[i + 8] < 100 and not data[i + 9]):
        r['details'].setdefault('installer', 'self-extracting ZIP archive')
        if depth >= MAX_NEST or ctx_expired(ctx):
            incomplete(r, UNOPENED)
        else:
            sub = new_result(r['path'] + '!appended ZIP archive', len(data) - lo)
            sub['name'], sub['kind'] = 'appended ZIP archive', 'zip'
            raw = io.BytesIO(bytes(data))
            analyze_zip(sub, raw, 'payload.zip', ctx, depth + 1)
            finalize(sub)
            subs.append(sub)
            ranges += _zip_ranges(raw)
    return subs, ranges


def _blank(data, lo, hi):
    return all(not data[p:min(p + 1 * MB, hi)].strip(b'\0') for p in range(lo, hi, 1 * MB))


# Texts of a setup's script that are worth rating as a command: they name one of the tools that come with Windows.
_SETUP_TOOL = re.compile(
    r'(?i)(?<![\w.-])(?:cmd|powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|reg|wmic|vssadmin|wbadmin|bcdedit|net1?|netsh|sc|'
    r'[wc]script|curl|msiexec|attrib|icacls|takeown|taskkill|fodhelper|installutil|regasm|msbuild|forfiles|cipher|wevtutil|fsutil|diskpart)'
    r'(?:\.exe)?["\']?\s+\S|\b(?:start-process|invoke-\w+|[as]et-mppreference|add-mppreference|new-object)\b')


_RUN_KEY = re.compile(r'(?i)\\currentversion\\run(?:once)?$')
STARTS_ITSELF = 'sets up automatic start (scheduled task, Run key, service or Startup folder)'
SETUP_SECONDS = 20.0                    # for a setup that is signed: what is in it was signed as well
SETUP_LIBS = {'941322a98820d73533bdfd8376db8567dfb9758e92867d36be5b9b1d08327b63'}     # AccessControl.dll, a plug-in of NSIS (packed)
NOT_INNOS = "runs a program of its own in place of Inno Setup's"


def setup_script(r, script, ctx):
    """Rates what the script of a setup starts and writes, by the same rules as the commands of running programs.
    script: [(what, text)], see setups.py. Returns the finished result, or None when it does nothing of note."""
    sub = new_result(r['path'] + '!script of the setup', sum(len(x) if isinstance(x, str) else sum(map(len, x)) for _, x in script))
    sub['name'], sub['kind'] = 'script of the setup', 'script'
    for kind, x in script:
        if ctx_expired(ctx):
            incomplete(sub, 'not all of the script of this setup was checked (time limit)')
            break
        if kind == 'reg':
            key, name, value = x
            x = value if _RUN_KEY.search(key) else f'reg add "{key}" /v "{name}" /d "{value}" /f'
        elif kind != 'run' and not _SETUP_TOOL.search(x[:8192]):
            continue
        analyze_command(sub, x)
    # Setting up a program to start with Windows is what setups are for.
    sub['reasons'][:] = [x for x in sub['reasons'] if x[1] != STARTS_ITSELF]
    if not sub['reasons'] and not sub['incomplete']:
        return None
    finalize(sub)
    return sub


def setup_package(r, data, lo, hi, ctx, depth):
    """Looks inside a setup made with NSIS or Inno Setup -> (finished results, [(start, end)] that was opened).
    Nothing is run or unpacked to disk."""
    import setups
    at, inno = setups.find_nsis(data, lo, hi), -1
    if at < 0:
        inno = setups.find_inno(data, 0, hi)
        if inno < 0:
            return [], []
    r['details'].setdefault('installer', 'setup made with ' + ('Inno Setup' if at < 0 else 'NSIS'))
    if depth >= MAX_NEST or ctx_expired(ctx):
        r.setdefault('packed_unread', []).append(UNOPENED)
        return [], []
    subs, count, left = [], 0, 0

    def check(name, blob, size):
        nonlocal count, left
        # Pictures, texts and libraries of data are left out, unless a program or an archive hides under such a name.
        if ext_of(name) not in INTERESTING_EXT and not is_program_start(blob[:20]) and not (blob[:4] == b'PK\x03\x04' or blob.startswith(tuple(s for s, _ in SFX_SIGS))):
            return
        if count >= 2000:
            left += 1
            return
        count += 1
        ctx['budget'] -= len(blob)
        if size < 20000 and hashlib.sha256(blob).hexdigest() in SETUP_LIBS:
            return
        sub = new_result(r['path'] + '!' + name, size)
        sub['name'] = name.replace('/', '\\').rsplit('\\', 1)[-1]
        if len(blob) == size:
            listed_hash(sub, blob)
        try:
            kind = sniff(blob, name)
            # Setups bring what they need as an archive of its own every day, so these are opened like the ones behind a program.
            packed = kind in ('7z', 'rar', 'cab') and len(blob) == size and _scan_carved(r, blob, kind, name, ctx, depth)
            if packed:
                sub = packed
            else:
                analyze_blob(sub, name, blob, ctx, depth + 1, size=size)
                finalize(sub)
                if (sub['incomplete'] or sub['error']) and sub['score'] < 20:   # said, without points, as for what lies behind a program
                    r.setdefault('packed_unread', []).append(f'could not check all of "{name[:60]}"')
                    sub['incomplete'], sub['error'] = False, ''
        except Exception as e:
            sub['error'] = str(e)[:100]
            finalize(sub)
        subs.append(sub)

    opened = []

    def beside(n):
        """setup-1.bin and so on, next to setup.exe on the disk. (In an archive they are files of their own, and packed.)"""
        p = f'{os.path.splitext(r["path"])[0]}-{n}.bin'
        if depth or not os.path.isfile(r['path']) or not os.path.isfile(p) or _not_here(getattr(os.stat(p), 'st_file_attributes', 0)):
            return None
        with open_shared(p) as f:
            opened.append(file_content(f))
        return opened[-1]

    all_time, signed = ctx['deadline'], False
    try:
        e = struct.unpack_from('<I', data, 0x3c)[0] + 24
        signed = struct.unpack_from('<I', data, e + (112 if data[e:e + 2] == b'\x0b\x02' else 96) + 36)[0] > 0
    except struct.error:
        pass
    if signed:                                                  # (whether the signature is good is only known later)
        ctx['deadline'] = min(all_time, time.time() + SETUP_SECONDS)
    late = 'not every file in this setup was checked (time or size limit)'
    try:
        stop = lambda: ctx_expired(ctx)                         # noqa: E731
        s = setups.Nsis(data, at, stop) if at >= 0 else setups.Inno(data, inno, stop, beside)
        script = setup_script(r, s.script, ctx)
        if script:
            subs.append(script)
        whole = not s.gap
        if at < 0:
            engine = s.engine()
            if engine:
                n = len(subs)
                check('engine of the setup.exe', engine, len(engine))
                # Inno Setup's own can do much that also malware does, so it only counts when there is more to it.
                own = s.version.encode('latin-1') in engine
                subs[n:] = [x for x in subs[n:] if x['score'] >= 45 or x['known_malware'] or not own]
                if not own:
                    add(r, 25, NOT_INNOS)
            if not s.base and not s.apart:
                incomplete(r, 'the files of this setup lie in other files beside it, so they were not checked here')
        for name, blob, size in s.files():
            if ctx_expired(ctx):
                whole = False
                break
            check(name, blob, size)
        if left or not whole:
            r.setdefault('packed_unread', []).append(late)
    except setups.Late:
        r.setdefault('packed_unread', []).append(late)
    except (setups.Bad, struct.error, IndexError) as e:
        r.setdefault('packed_unread', []).append(f'the files in this setup could not all be opened ({e}), so they were not all checked'
                                                 if isinstance(e, setups.Bad) else UNOPENED)
        return subs, []
    finally:
        ctx['deadline'] = all_time
        for m in opened:
            if not isinstance(m, bytes):
                m.close()
    return subs, [(at, s.end) if at >= 0 else (s.start, s.end)]


def _tried_packing(data, a, b, files):
    """Is this gap only what .NET's packer left behind? It compresses a file first, and when that saves too little, goes
    back and writes the file as it is, from the next multiple of 4,096 on. The start of the compressed one stays in the
    space before it: then what comes out of the gap is the start of that very file, which is checked."""
    size = next((sz for _, off, sz, csz, _ in files if off == b and not csz), 0)
    if not size or b % 4096 or b - a >= 4096:
        return False
    try:
        z = zlib.decompressobj(-15)
        out = z.decompress(bytes(data[a:b]), 4 * MB)
        return 0 < len(out) <= size and not z.unconsumed_tail and not z.unused_data.strip(b'\0') and out == bytes(data[b:b + len(out)])
    except zlib.error:
        return False


def installer_payloads(r, data, kind, ctx, depth, truncated):
    """Looks inside self-extracting programs (an archive glued after the program) and MSI packages (cabinets and
    programs stored inside), and scans the files they would install. Nothing is installed or run."""
    if truncated:
        return
    subs = []
    if kind == 'pe':
        subs += packed_javascript(r, data, ctx, depth) + office_addin(r, data, ctx, depth) + told_in_resources(r, data, ctx, depth) + inside_dotnet(r, data, ctx, depth)
    end = pe_image_end(data) if kind == 'pe' else 0
    manifest = []
    files = dotnet_bundle(data, end, manifest) if kind == 'pe' else None
    if files:
        dotnet_bundle_members(r, data, files, ctx, depth)
        # Anything the app's own list doesn't name (and that is not empty space, or a signature) was put there by
        # something else. The 32 bytes that mark such an app can be copied, so the list is not taken at its word.
        ranges = [(off, off + (csz or sz)) for _, off, sz, csz, _ in files] + [tuple(manifest)]
        try:
            e = struct.unpack_from('<I', data, 0x3c)[0] + 24
            at, size = struct.unpack_from('<II', data, e + (112 if data[e:e + 2] == b'\x0b\x02' else 96) + 32)
            if at >= manifest[1] and size and not cert_table_extra(data, at, size):
                ranges.append((at, at + size))
        except struct.error:
            pass
        odd = [(a, b) for a, b in _gaps(ranges, end, len(data)) if not _blank(data, a, b) and not _tried_packing(data, a, b, files)]
        left = 0
        for k, (a, b) in enumerate(odd):
            more, opened = open_glued(r, data, a, b, ctx, depth) if k < 20 else ([], [])
            subs += more
            left += sum(y - x for x, y in _gaps(opened, a, b) if y - x > 4096 or not opened)
        if left:
            incomplete(r, f"{human(left)} of data in this app is not in the app's own list of files, so it was not checked")
    elif kind == 'pe':
        if end and len(data) > end:
            own = subs                                      # (what was found in the program itself)
            subs, ranges = python_package(r, data, end, len(data), ctx, depth)
            if not ranges:
                subs, ranges = setup_package(r, data, end, len(data), ctx, depth)
                if ranges:
                    for a, b in _gaps(ranges, end, len(data)):
                        more, opened = open_glued(r, data, a, b, ctx, depth) if b - a > 64 else ([], [])
                        subs, ranges = subs + more, ranges + opened
            elif ranges:
                _only_a_starter(r, data, subs, ranges, end)
                for a, b in _gaps(ranges, end, len(data)):
                    more, opened = open_glued(r, data, a, b, ctx, depth) if b - a > 64 else ([], [])
                    subs, ranges = subs + more, ranges + opened
            if not ranges:
                more, ranges = open_glued(r, data, end, len(data), ctx, depth)
                subs += more
            subs = own + subs
            left = sum(b - a for a, b in _gaps(ranges, end, len(data))
                       if b - a > 4096 and entropy(sample(data, a, b - a)) > 7.6)
            if ranges and not left and not r.get('packed_unread'):
                # what lies behind the program is what it installs: opened, and rated by itself
                r['reasons'] = [(0, x[1] + ', which was opened', x[2]) if x[1].startswith('carries ') and x[1].endswith('after the program (normal for installers)') else x
                                for x in r['reasons']]
            if left > 1 * MB:                               # finalize() says so, unless a signature vouches for the file
                r.setdefault('packed_unread', []).append(
                    f'{human(left)} of packed data in this program could not be opened, so it was not checked')
    if kind == 'pe':
        subs += open_glued(r, data, *resource_part(data), ctx, depth, resources=True)[0]
    elif kind == 'ole':
        missed = []
        cabs = [x for x in ole_big_streams(data, 64, b'MSCF', missed, small=True) if len(x) > 60]     # (an empty one is 36 bytes)
        if cabs:
            r['details']['installer'] = f'{len(cabs)} cabinet(s) of files inside'
        if missed:
            incomplete(r, f'{len(missed)} more cabinet(s) of files in this installer were not opened (limit)')
        for n, cab in enumerate(cabs, 1):
            sub = _scan_carved(r, cab, 'cab', f'installer files (cabinet {n})', ctx, depth)
            if sub:
                subs.append(sub)
            else:
                incomplete(r, UNOPENED)
        subs += msi_programs(r, data, ctx, depth)
        msi_steps(r, data, ctx)
    if subs:
        merge_members(r, subs)


def _msi_script(name, head):
    """Is this stream of an MSI package plain text that someone put in it? The package's own tables (their names start
    with one certain letter) hold text too: every sentence of the installer's windows, one after the other."""
    if name[:1] in ('\u4840', '\x05') or rtf_start(head) or len(head.strip(b'\0')) < 16:
        return False
    wide = head[:2] in (b'\xff\xfe', b'\xfe\xff') or len(head) >= 32 and (not any(head[1:32:2]) or not any(head[:32:2]))
    text = head.replace(b'\0', b'') if wide else head
    odd = sum(c < 9 or 13 < c < 32 for c in text)
    # A remark can hold a few odd characters without the script minding, so a few don't make it something else.
    return not odd or 0 not in text and odd * 20 <= len(text) and sum(c > 126 for c in text) * 10 <= len(text)


def msi_programs(r, data, ctx, depth):
    """The programs and scripts an MSI package carries outside its cabinets: small helpers it runs while it installs.
    Nearly every package has such programs. They have no file names there, so nothing is said about a name."""
    subs, missed = [], []
    progs = list(dict.fromkeys(ole_big_streams(data, 200, b'MZ', missed, small=True)))
    texts = list(dict.fromkeys(ole_big_streams(data, 50, b'', missed, small=True, want=_msi_script)))
    todo = [(f'installer helper program {n}', x, None) for n, x in enumerate(progs, 1)] + \
        [(f'installer script {n}', x, 'script') for n, x in enumerate(texts, 1)]
    for n, (label, blob, what) in enumerate(todo):
        if ctx_expired(ctx) or depth >= MAX_NEST:
            missed += todo[n:]
            break
        ctx['budget'] -= len(blob)
        sub = new_result(r['path'] + '!' + label, len(blob))
        listed_hash(sub, blob)
        try:
            analyze_blob(sub, label, blob[:64 * MB], ctx, depth + 1, size=len(blob), kind=what)
        except Exception as e:
            sub['error'] = str(e)[:100]
        sub['reasons'] = [x for x in sub['reasons'] if not x[1].startswith(('was renamed (', 'is a renamed copy of '))]
        finalize(sub)
        subs.append(sub)
    if missed:
        incomplete(r, f'{len(missed)} helper program(s) or script(s) inside this installer were not checked (time/size limit)')
    return subs


UNPACK_SECONDS = 60.0


def cab_file_list(f):
    """Installers made with WiX (Node.js, for one) store equal files once and list them several times. tar.exe refuses
    such a cabinet as damaged, because every entry must start where the one before it ended. It also wants zeros in the
    header where Windows takes anything. Returns (the start of the cabinet as tar.exe takes it, {place in its list: other
    names of the same file}, files left out), or None when the cabinet is fine as it is or cannot be put right. f is at
    the start of the cabinet and ends up anywhere."""
    h = f.read(36)
    if len(h) < 36 or h[:4] != b'MSCF':
        return None
    at, folders, count = struct.unpack_from('<I', h, 16)[0], *struct.unpack_from('<HH', h, 26)
    zeros = h[:4] + bytes(4) + h[8:12] + bytes(4) + h[16:20] + bytes(4) + h[24:]
    only_zeros = (zeros, {}, 0) if zeros != h else None
    if not 36 <= at <= 1 * MB or not count:
        return only_zeros
    b = bytearray(zeros + f.read(at - 36 + count * 273))    # 16 bytes and a name of up to 256
    rows, p = [], at
    for _ in range(count):
        end = b.find(0, p + 16, p + 16 + 257)
        if end < 0:
            return only_zeros
        size, start, folder = struct.unpack_from('<IIH', b, p)
        if folder >= folders:
            return only_zeros                           # damaged, or it goes on in another cabinet
        utf8 = struct.unpack_from('<H', b, p + 14)[0] & 0x80
        rows.append((folder, start, size, bytes(b[p:end + 1]), bytes(b[p + 16:end]).decode('utf-8' if utf8 else 'cp1252', 'replace')))
        p = end + 1

    def weight(row):
        ext = ext_of(row[4])
        return (ext not in DANGEROUS, ext not in INTERESTING_EXT)
    kept, others, lost, last, due = [], {}, 0, None, 0
    for row in sorted(rows, key=lambda x: x[:3] + weight(x)):
        folder, start, size = row[:3]
        if folder != last:
            last, due = folder, 0
        if start == due:
            kept.append(row)
            due += size
        elif kept and size and row[:3] == kept[-1][:3]:
            others.setdefault(len(kept), []).append(row[4])
        elif start < due:
            lost += size > 0                            # it begins inside another file
        else:
            return only_zeros
    if not others and not lost and kept == rows:
        return only_zeros
    new = b''.join(row[3] for row in kept)
    b[at:at + len(new)] = new
    struct.pack_into('<H', b, 28, len(kept))
    return bytes(b), others, lost


CAB_PARTS_MAX = 128 * MB


def cab_parts(path, ctx):
    """The files of a cabinet that tar.exe does not take but Windows does (see cabgaps.py), as a zip in memory, which is then
    checked like any other: (the zip, how many files are in it from start to end, are those all?)."""
    import cabgaps
    d, box, n = work_folder(), io.BytesIO(), 0
    left = room = min(CAB_PARTS_MAX, max(ctx['budget'], 0))          # to unpack; to keep (files can lie inside one another)
    try:
        with open_shared(path) as f, zipfile.ZipFile(box, 'w') as z:
            folders, files, whole = cabgaps.read(f, os.path.getsize(path))
            for i, folder in folders.items():
                mine = [x for x in files if x[1] == i]
                need, data = max([start + length for _, _, start, length in mine], default=0), b''
                if need:
                    if ctx_expired(ctx) or left <= 0:
                        whole = False
                        break
                    try:
                        blob, size = cabgaps.part(f, 0, folder, min(need, left))
                    except cabgaps.Broken:
                        whole = False
                        continue
                    tmp = os.path.join(d, 'part.cab')
                    with open(tmp, 'wb') as g:
                        g.write(blob)
                    del blob
                    with open(tmp, 'rb') as g:
                        try:
                            data = subprocess.run([TAR_EXE, '-b', '8192', '-xOf', '-'], stdin=g, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                                  cwd=os.path.dirname(TAR_EXE), timeout=max(1.0, min(UNPACK_SECONDS, ctx['deadline'] - time.time())),
                                                  creationflags=(0x08000000 | 0x00004000) if IS_WINDOWS else 0).stdout
                        except subprocess.TimeoutExpired:
                            whole = False
                            break
                left -= len(data)
                for name, _, start, length in mine:
                    piece = memoryview(data)[start:start + length]
                    room -= len(piece)
                    if len(piece) < length or room < 0:
                        whole = False
                        if not piece or room < 0:
                            continue
                    n += len(piece) == length
                    z.writestr(zipfile.ZipInfo(name or '_'), piece)
        return box, n, whole
    finally:
        shutil.rmtree(d, ignore_errors=True)


def analyze_cab(r, path, ctx, depth, own=False):
    """A cabinet. When tar.exe gives up on it, its files are looked for as Windows does."""
    import cabgaps
    before = copy.deepcopy(r)
    was = _analyze_cab(r, path, ctx, depth, own)
    if not r['incomplete'] or before['incomplete'] or r['bomb'] or ctx_expired(ctx):
        return
    try:
        if was:                                              # (the first try wrote a shorter list into our copy)
            with open(path, 'r+b') as f:
                f.write(was)
        box, n, whole = cab_parts(path, ctx)
    except (cabgaps.Broken, struct.error, OSError):
        return
    had = int(re.sub(r'\D', '', r['details'].get('entries', '')) or 0)
    if n < max(1, had + (not whole)):                        # what the first try saw is worth more
        return
    r.clear()
    r.update(before)
    analyze_zip(r, box, r['name'], ctx, depth)
    if not whole:
        incomplete(r, 'only part of this CAB archive could be checked (damaged or unusual entries)')


def _analyze_cab(r, path, ctx, depth, own=False):
    """A cabinet, put right first where tar.exe would refuse it. own: `path` is a temporary copy of ours, which may be
    changed. Any other cabinet that needs it is copied first, for the moment. (Not through a pipe: that hands tar.exe the
    cabinet in tiny pieces, see analyze_libarchive.)"""
    d = was = None
    try:
        try:
            with open_shared(path) as f:
                start, others, lost = cab_file_list(f) or (None, {}, 0)
                if start and own:
                    f.seek(0)
                    was = f.read(len(start))
                    with open(path, 'r+b') as out:
                        out.write(start)
                elif start:
                    d = work_folder()
                    path = os.path.join(d, 'payload.cab')
                    f.seek(len(start))
                    with open(path, 'wb') as out:
                        out.write(start)
                        while out.tell() < 1 * GB and not ctx_expired(ctx):     # no more than that is unpacked either
                            piece = f.read(4 * MB)
                            if not piece:
                                break
                            out.write(piece)
                        else:
                            incomplete(r, 'only the start of this CAB archive was read (time/size limit)')
        except OSError as e:
            r['details']['note'] = f'CAB contents could not be opened ({e.__class__.__name__})'
            _incomplete(r, 'CAB contents were not checked')
            return
        if lost:
            incomplete(r, f'{lost:,} entries of this CAB archive lie inside other files and were not opened')
        analyze_libarchive(r, path, 'cab', ctx, depth, others)
        return was
    finally:
        if d:
            shutil.rmtree(d, ignore_errors=True)


def length_said(head, kind):
    """How long a 7Z or CAB archive says at its start that it is (0: it does not say). One that is shorter broke off while it was
    downloaded or copied, and no program can open it."""
    if kind == '7z' and len(head) >= 32 and zlib.crc32(head[12:32]) == struct.unpack_from('<I', head, 8)[0]:
        at, size = struct.unpack_from('<QQ', head, 12)
        return 32 + at + size
    if kind == 'cab' and len(head) >= 36 and head[:8] == b'MSCF\0\0\0\0':
        return struct.unpack_from('<I', head, 8)[0]
    return 0


def not_whole(path, kind, name):
    try:
        with open_shared(path) as f:
            return os.path.getsize(path) < length_said(f.read(64), kind) and not ext_of(name).isdigit()
    except OSError:
        return False                                   # (digits: a.7z.001, whose other parts are files of their own)


def analyze_libarchive(r, path, kind, ctx, depth, others=None):
    """7z, RAR and CAB: Windows' tar.exe re-packs the entries as a tar stream on its stdout, which is read here.
    Nothing is extracted to disk and nothing inside is run. others: {place in the archive: other names of that file}."""
    others = others or {}
    try:
        packed = max(os.path.getsize(path), 1)
    except OSError:
        packed = 1
    # What is only passed over (all but the first 64 MB of a file) does not use up the budget: the setup of an Electron app often
    # unpacks to a gigabyte, and the app itself comes last. How long it may take is limited below.
    cap = max(0, min(ctx['budget'], 1 * GB) + 3 * GB) if ctx['budget'] > 0 else 0
    try:
        # Read from its input ("@-"), not by name: tar.exe cannot open a name with letters outside the PC's own language.
        with open_shared(path) as src_file:
            # Cabinets are read in pieces of 4 MB: tar.exe breaks off in some that are packed with LZX when a piece
            # ends in the wrong place, and with its usual small pieces that happens in ordinary installers.
            p = subprocess.Popen([TAR_EXE, *(['-b', '8192'] if kind == 'cab' else []), '-cf', '-', '--format', 'pax', '@-'],
                                 stdin=src_file, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 cwd=os.path.dirname(TAR_EXE),       # it looks for helper programs in the current folder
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
    members, dangerous_names, declared, n, stopped, err, skipped = [], [], 0, 0, '', '', 0
    rooms, looked, files, notes = (_Room(ctx=ctx), _Room(800, ctx)), 0, [], {}
    src = _Capped(p.stdout, cap)
    try:
        with tarfile.open(fileobj=io.BufferedReader(src, 1 * MB), mode='r|') as tf:
            for ti in tf:
                n += 1
                if n > 20000:
                    stopped = 'it holds more than 20,000 files'
                    break
                if ctx_expired(ctx):
                    stopped = 'the scan ran out of time'
                    break
                if not tar_file(ti):
                    continue
                declared += ti.size
                mname = ti.name
                mext = ext_of(mname)
                if len(files) < 2000:
                    files.append((mname, 'hidden' in (ti.pax_headers or {}).get('SCHILY.fflags', '').split(',')))
                same = [mname] + others.get(n, [])
                for one in same:
                    name_checks(r, one, 'inside archive: ')
                    if '..' in one.replace('\\', '/').split('/') or one.startswith(('/', '\\')) or one[1:3] == ':\\':
                        add(r, 20, f'entry "{one[:60]}" would be written outside the extraction folder')
                if ti.size > 2 * GB and ti.size > 200 * packed:
                    bomb(r, f'"{mname[:60]}" unpacks to {human(ti.size)} from a {human(packed)} archive')
                    break
                if declared > 20 * GB:
                    if declared > 200 * packed:
                        bomb(r, f'archive declares {human(declared)} of contents')
                    else:
                        stopped = 'it is larger than Ellis reads in one scan'
                    break
                dangerous_names += [one for one in same if ext_of(one) in DANGEROUS]
                # The files come in the archive's own order, so programs and scripts have a limit of their own:
                # any number of harmless files in front of one must not keep it from being opened.
                f, head, room, small = None, b'', rooms[mext in DANGEROUS], False
                if time.time() > enough:
                    skipped += ti.size > 0
                    continue
                if mext not in INTERESTING_EXT:
                    if ti.size < 12:
                        continue
                    f = tf.extractfile(ti)          # a harmless name: a small file gets a quick look, of a large one the start
                    head = f.read(2 * MB if ti.size <= 2 * MB else 20) if f else b''
                    if is_note(mname, ti.size) and len(notes) < 50:
                        notes[mname] = get_text(head, 64 * KB, True)
                    room, small = rooms[1], ti.size <= 2 * MB and not is_program_start(head)
                    if small and _nothing_to_check(mname, head):
                        ctx['budget'] -= len(head)
                        continue
                    if not small and not is_program_start(head):
                        continue
                    looked += small
                full = looked > 2000 if small else not room.take(ti.size, mname)
                if full and (small or not room.may_look(mname, ti.size)):
                    skipped += 1
                    continue
                if ti.size > src.left:
                    stopped = 'it is larger than Ellis reads in one scan'
                    break
                f = f or tf.extractfile(ti)
                if not f:
                    continue
                data = head + f.read(min(ti.size, read_most(mname, ti.size, depth, ctx)) - len(head))
                ctx['budget'] -= len(data)
                if full and not room.starts_something(mname, data):
                    skipped += 1
                    continue
                subs, exts = [], {mext}
                for one in same:                        # the same file under names that Ellis treats differently
                    if one is not mname:
                        if ext_of(one) in exts or ext_of(one) not in INTERESTING_EXT:
                            continue
                        exts.add(ext_of(one))
                        if ctx_expired(ctx):
                            incomplete(r, f'"{one[:60]}" inside was not checked (time/size limit)')
                            break
                    sub = new_result(r['path'] + '!' + one, ti.size)
                    sub['name'] = os.path.basename(one.replace('\\', '/'))
                    if len(data) >= ti.size:
                        listed_hash(sub, data)
                    try:
                        analyze_blob(sub, one, data, ctx, depth + 1, size=ti.size)
                    except Exception as e:
                        sub['error'] = str(e)[:100]
                    finalize(sub)
                    subs.append(sub)
                members.append(worst_of(subs))
        while not n and p.stdout.read(1 * MB):      # an empty archive: let tar.exe end by itself, for its exit code
            pass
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
    elif n == 0 and kind == 'zst' and (err or msg or p.returncode) and not timed_out.is_set():
        # (a single packed file. Programs keep their own data like this, Blender for one: only noted, unless the name says more)
        r['details'].pop('entries', None)
        if ext_of(r['name']) in INTERESTING_EXT and analyze_zst(r, path, ctx, depth):
            return
        note = 'holds one packed file, which Ellis cannot open'
        r['details']['note'] = note
        if ext_of(r['name']) == 'tzst' or ext_of(os.path.splitext(r['name'])[0]) in INTERESTING_EXT:
            _incomplete(r, note)
    elif n == 0 and (err or msg or p.returncode) and not timed_out.is_set() and not_whole(path, kind, r['name']):
        add(r, 5, f'this {kind.upper()} archive is not whole: its end is missing, as after a download that broke off, so no program can open it')
        _incomplete(r, f'{kind.upper()} contents were not checked')
    elif n == 0 and (err or msg or p.returncode) and not timed_out.is_set():
        add(r, 20, f'Ellis could not open this {kind.upper()} archive (damaged, password-protected or an unusual '
                   f'variant) - check the files after extracting')
        _incomplete(r, f'{kind.upper()} contents were not checked')
    elif err or (msg and 'error' in msg) or stopped:
        incomplete(r, f'only part of this {kind.upper()} archive could be checked'
                      + (f' ({stopped})' if stopped else ' (damaged or unusual entries)'))
    if dangerous_names:
        add(r, 5, f'contains {len(dangerous_names)} program/script file(s), e.g. {dangerous_names[0][:60]}')
    if n and not (stopped or err or r['bomb']):
        put_together(r, files, notes, members, 'encrypt' in msg or 'passphrase' in msg or 'password' in msg)
    merge_members(r, members)


def analyze_iso(r, data, ctx, depth, truncated=False):
    """Disc images. Reads the plain file list of ISO 9660, the Joliet one (long names) and the UDF one (udffile.py), which
    Windows prefers when there is one, because they can be made to list different files."""
    import udffile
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
        listed = None
        if udf:
            try:
                listed, whole = udffile.files(data)
                if not whole:
                    incomplete(r, 'the disk image is damaged, or its list of files too long, so not everything was checked')
            except (udffile.Broken, struct.error, IndexError):
                pass
        if not roots and listed is None:
            add(r, 3, 'disk image contents not inspected (UDF/other format)')
            _incomplete(r, 'this disk image format is not opened, so its contents were not checked')
            return
        entries, budget, cut = [], {}, {'deep': False, 'short': False, 'long': False, 'bad': False}

        def walk_dir(lba, ln, prefix, lvl, enc, seen, out):
            if lba in seen:                         # a folder that lists itself or an earlier folder
                return
            seen.add(lba)
            off, end = lba * 2048, lba * 2048 + min(ln, 4 * MB)
            cut['short'] |= end > len(data)
            cut['long'] |= ln > 4 * MB
            while off < end and off < len(data):
                budget['records'] += 1
                if budget['records'] > 50000 or ctx_expired(ctx):
                    raise OverflowError
                rl = data[off]
                if rl == 0:
                    off = (off // 2048 + 1) * 2048
                    continue
                if rl < 34 or off + rl > len(data):
                    cut['bad'] = True                   # the rest of this folder; the others are still read
                    return
                # Byte 1: how many blocks of attributes lie in front of the contents
                elba = struct.unpack_from('<I', data, off + 2)[0] + data[off + 1]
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
        udf_files = []
        trees, stopped = [('udf', udf_files)] if listed else [], False
        lists_cut = udf                             # with a UDF list Windows shows that one, not these two
        # Each list has a limit of its own, so a long or damaged one does not keep the other from being read.
        starts = [(struct.unpack_from('<I', data, root + 2)[0] + data[root + 1], struct.unpack_from('<I', data, root + 10)[0], enc)
                  for root, enc in roots]
        for lba, ln, enc in dict.fromkeys(starts):
            out, budget['records'] = [], 0
            trees.append((enc, out))
            try:
                walk_dir(lba, ln, '', 0, enc, set(), out)
            except OverflowError:
                lists_cut = stopped = True
        if stopped:
            incomplete(r, f'stopped reading the disk image\'s folders after {sum(len(t[1]) for t in trees):,} files (limit)')
        if cut['deep']:
            incomplete(r, 'folders nested more than 16 deep in the disk image were not opened')
        if cut['bad']:
            add(r, 6, 'disk image is damaged')
            _incomplete(r, 'the disk image is damaged, so not all of it was checked')
        if cut['long']:
            incomplete(r, 'a folder in the disk image has too long a list of files to read whole')
        if udf and listed is None:
            incomplete(r, 'the disk image also has a UDF file list (the one Windows uses), which Ellis could not read')
        for name, pieces, size, hidden in listed or ():
            if len(pieces) == 1 and pieces[0][0] >= 0 and pieces[0][0] % 2048 == 0 and pieces[0][1] == size:
                pieces = pieces[0][0] // 2048                       # in one piece, as in the other two lists
            udf_files.append((name, pieces, size, hidden))
        # UDF and Joliet names first (they are what Windows shows), then anything only the plain list has. Two names may share
        # one piece of data, and what counts is what Windows would do with each: README.TXT must not hide RUN.BAT.
        # The plain list cuts endings to three letters, so that much of them is compared between the two lists (PAGE.HTM
        # is page.html); a harmless RUN.BATX does not stand for a RUN.BAT.
        trees.sort(key=lambda t: ('udf', 'utf-16-be', 'latin1').index(t[0]))
        have, short = set(), set()
        for enc, out in trees:
            for e in out:
                ext = ext_of(e[0])
                if e[2] == 0 and (e[0].lower(), 0) not in have or e[2] and (e[1], e[2], ext) not in have and (enc != 'latin1' or (e[1], e[2], ext) not in short):
                    entries.append(e)
                have.add((e[1], e[2], ext) if e[2] else (e[0].lower(), 0))
                if enc != 'latin1' and (ext in INTERESTING_EXT or ext[:3] not in INTERESTING_EXT):
                    short.add((e[1], e[2], ext[:3]))
        beyond = sum(1 for e in entries if e[2] and (e[1] * 2048 + e[2] if isinstance(e[1], int) else max((a + n for a, n in e[1]), default=0)) > len(data))
        if truncated:
            incomplete(r, f'only the first {human(len(data))} of this disk image was read')
        elif beyond or cut['short']:
            incomplete(r, 'the disk image is damaged or cut short: ' + (f'{beyond:,} files in it lie' if beyond else 'part of its file list lies')
                       + ' past its end, so not everything was checked')
        if len(trees) > 1:
            sets = [{(e[1], e[2]) for e in out if e[2]} for _, out in trees]
            # Only lists that were read whole can be compared. A file that lies past the end changes nothing here:
            # one bad entry must not switch this off.
            if sets[0] != sets[1] and not (lists_cut or any(cut.values())):
                add(r, 25, 'disk image lists different files to Windows than to other tools - a way to hide what is inside')
    except (struct.error, IndexError):
        add(r, 6, 'disk image is damaged')
        _incomplete(r, 'the disk image is damaged, so not all of it was checked')
        return

    def part(e, most):
        if isinstance(e[1], int):
            return bytes(data[e[1] * 2048: e[1] * 2048 + min(e[2], most)])
        return udffile.read(data, e[1], min(e[2], most))
    image_files(r, entries, lambda e: part(e, read_most(e[0], e[2], depth, ctx)), ctx, depth, peek=lambda e: part(e, 20))


PEEK_MAX = 20000                # files in one image whose first bytes are read to see what they really are
IMPORTS_MAX = 65536             # imported functions read from one program; real ones have a few thousand


def is_program_start(head):
    return head[:2] == b'MZ' or head[:20] == LNK_MAGIC


def image_files(r, entries, read, ctx, depth, peek=None, also=()):
    """The files found in a disk image (.iso, .vhd, .vhdx): what the layout says, then each file that could carry an
    attack is opened. entries: (name, anything `read` needs, size, hidden); read(entry) returns the file's bytes.
    peek(entry) returns a file's first 20 bytes: with it, a file whose name says "picture" but which starts like a
    program or a shortcut is opened too. also: names of files that are opened whatever they are called."""
    r['details']['image files'] = ', '.join(e[0] for e in entries[:12]) + (' ...' if len(entries) > 12 else '')
    hidden = [e for e in entries if e[3]]
    exts = {ext_of(e[0]) for e in entries}
    if hidden:
        add(r, 20, f'disk image contains hidden files ({", ".join(e[0] for e in hidden[:4])})')
    if 'lnk' in exts and exts & {'dll', 'exe', 'bat', 'cmd', 'vbs', 'js', 'ps1'}:
        add(r, 30, 'disk image with a shortcut plus programs/scripts - the classic malware ISO layout')
    members, unopened = [], []
    for e in entries:
        if ext_of(e[0]) in SCRIPT_COMPILED and '__pycache__/' not in e[0].replace('\\', '/'):
            unread_code(r, e[0])
    todo, texts = [e for e in entries if ext_of(e[0]) in INTERESTING_EXT or e[0] in also], []
    if peek:
        rest = [e for e in entries if ext_of(e[0]) not in INTERESTING_EXT and e[2] >= 12 and e[0] not in also]
        for k, e in enumerate(rest[:PEEK_MAX]):
            if ctx_expired(ctx):
                incomplete(r, f'{len(rest) - k:,} files in the disk image were not looked at (time/size limit)')
                rest = []
                break
            whole = e[2] <= 256 * KB and k < 5000           # a small file gets the quick look of one in an archive
            try:
                head = read(e) if whole else peek(e)
            except Exception:
                unopened.append(e[0])
                continue
            if whole:
                ctx['budget'] -= len(head)
            if is_program_start(head):
                todo.append(e)
            elif whole and not _nothing_to_check(e[0], head):
                texts.append(e)
        if len(rest) > PEEK_MAX:
            incomplete(r, f'{len(rest) - PEEK_MAX:,} files in the disk image were not looked at (limit of {PEEK_MAX:,})')
    todo.sort(key=lambda e: (e[0] not in also and ext_of(e[0]) not in DANGEROUS and ext_of(e[0]) in INTERESTING_EXT, ext_of(e[0]) in SCRIPT_MORE, e[2]))
    todo, room, over = todo + texts, _Room(ctx=ctx), 0
    for k, e in enumerate(todo):
        if ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k:,} files in the disk image were not opened (time/size limit)')
            break
        nm, esz = e[0], e[2]
        full = nm not in also and not room.take(esz, nm)
        if full and not room.may_look(nm, esz):
            over += 1
            continue
        try:
            blob = read(e)
        except Exception:
            unopened.append(nm)
            continue
        ctx['budget'] -= len(blob)
        if full and not room.starts_something(nm, blob):
            over += 1
            continue
        sub = new_result(r['path'] + '!' + nm, esz)
        if len(blob) >= esz:
            listed_hash(sub, blob)
        analyze_blob(sub, nm, blob, ctx, depth + 1, size=esz)
        finalize(sub)
        members.append((e[1] if callable(e[1]) else k, sub))
    if over:
        incomplete(r, f'{over:,} more files in the disk image were not opened (too many)')
    if unopened:
        incomplete(r, f'could not open "{unopened[0][:60]}" in the disk image'
                      + (f' and {len(unopened) - 1:,} more' if len(unopened) > 1 else ''))
    kept = {}                       # a file with several names on a disk is still one file: only its worst name counts
    for one, sub in sorted(members, key=lambda m: -m[1]['score']):
        best = kept.setdefault(one, sub)
        if sub['incomplete'] or sub['error']:
            best['incomplete'] = True
    merge_members(r, list(kept.values()))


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
    image_files(r, entries, lambda e: e[1](read_most(e[0], e[2], depth, ctx)), ctx, depth, peek=lambda e: e[1](20))


def analyze_wim(r, data, ctx, depth, truncated=False):
    """A Windows image (.wim): 7-Zip opens one like an archive, and mails have carried programs in them."""
    import wimfile
    if depth > MAX_NEST:
        bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        return
    try:
        files, notes = wimfile.files_in(data, lambda: ctx_expired(ctx))
    except Exception:
        incomplete(r, 'this Windows image could not be opened, so its contents were not checked')
        return
    for text in notes:
        incomplete(r, text)
    if truncated:
        incomplete(r, f'only the first {human(len(data))} of this Windows image was read')
    entries = [(nm, rd, size, hid and ext_of(nm) in DANGEROUS) for nm, size, hid, rd in files]
    also = set()
    if ext_of(r['name']) == 'ppkg' or any(ext_of(e[0]) == 'provxml' for e in entries):
        import coderules as C
        texts, lost, first = [e for e in entries if ext_of(e[0]) in ('xml', 'provxml')], 0, ''
        for k, e in enumerate(texts):
            if ctx_expired(ctx):
                lost += len(texts) - k
                break
            try:
                found = C.setup_commands(get_text(e[1](4 * MB), 4 * MB, True))
            except Exception:
                lost += 1
                continue
            if found:
                also.add(e[0])
                first = first or found[0]
        if lost:
            incomplete(r, f'{lost:,} of the settings in this provisioning package could not be read')
        if first:
            add(r, 15, f'is a provisioning package: whoever opens it and agrees lets it set up Windows and run a command with full rights ("{first[:60]}")')
    image_files(r, entries, lambda e: e[1](read_most(e[0], e[2], depth, ctx)), ctx, depth, peek=lambda e: e[1](20), also=also)


RTF_READ = 128 * MB
PAGE_FILES = 64 * MB       # how far a web page is searched for a file it carries (for all else 16 MB)
OLE_READ = 128 * MB        # old Office documents and Outlook mails. Of an .msi 32 MB: nearly all of one is cabinets, which are opened by themselves
ICS_READ = 128 * MB
BOOK_READ = 128 * MB       # notebooks (.ipynb)
ONE_READ = 128 * MB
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


def dropped_files(r, data, ctx, depth):
    """Files somebody dropped into an Office document (an icon in it; a double-click opens them): taken out and checked like files in an
    archive. In a .docx, .xlsx or .pptx each lies in a small Compound File of its own, in a .doc or .xls in a stream of the document, in a .ppt
    packed inside the presentation."""
    b, missed = bytes(data[:OLE_READ]), []
    streams = ole_big_streams(b, 41, missed=missed, name='\x01ole10native')
    room = 64 * MB
    if len(streams) < 41:
        for v in ole_big_streams(b, 2, name='powerpoint document'):
            officeways.told(r, officeways.old_shapes(v), ctx)
            view = memoryview(v)
            for k, m in enumerate(re.finditer(rb'\x10\x00\x11\x10....(....)(?=[\x08\x18\x28\x38\x48\x58\x68\x78])|\x00\x00\x11\x10(....)(?=\xd0\xcf\x11\xe0)', v, re.S)):
                if k >= 40 or room <= 0 or ctx_expired(ctx):
                    missed.append(0)
                    break
                if m[2]:                                    # (not packed)
                    inner = v[m.end():m.end() + min(struct.unpack('<I', m[2])[0], room)]
                else:
                    try:                                    # (without the two bytes in front and the checksum, which need not be right)
                        inner = zlib.decompressobj(-15).decompress(view[m.end() + 2:], min(struct.unpack('<I', m[1])[0] + 1, room))
                    except zlib.error:
                        continue
                room -= len(inner)
                if inner[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
                    streams += ole_big_streams(inner, 4, missed=missed, name='\x01ole10native')
    members = []
    for k, v in enumerate(streams):
        pack = _ole_package(v[4:])
        if not pack or not pack[1]:
            continue
        name, blob, short = pack
        if depth >= MAX_NEST:
            incomplete(r, 'a file dropped into this document was not opened (nested too deep)', 0)
            return
        if k >= 40 or ctx['budget'] <= 0 or ctx_expired(ctx):
            missed.append(0)
            break
        ctx['budget'] -= len(blob)
        name_checks(r, name, 'dropped into the document: ')
        sub = new_result(r['path'] + '!' + name, len(blob))
        sub['name'] = name
        listed_hash(sub, blob)
        try:
            analyze_blob(sub, name, blob, ctx, depth + 1, size=len(blob))
        except Exception as e:
            sub['error'] = str(e)[:100]
        finalize(sub)
        members.append(sub)
        if (sub['kind'] in ('pe', 'script', 'lnk', 'urlfile') or ext_of(name) in DANGEROUS) and not any('embedded program' in x[1] for x in r['reasons']):
            add(r, 25, 'document has an embedded program or script')
        if short:
            missed.append(0)
    if members:
        r['details']['files dropped into it'] = ', '.join(x['name'] for x in members[:5])[:200]
    if missed:
        incomplete(r, 'not every file dropped into this document could be checked', 0)
    merge_members(r, members)


def analyze_rtf(r, data, ctx, depth):
    """Objects embedded in an RTF document: a file dropped into it (Word shows an icon; a double-click runs it) or
    another document. Each is taken out of its hex text and checked like a file in an archive."""
    b = bytes(data[:RTF_READ])
    rtf_dde(r, b, ctx)
    for m in itertools.islice(re.finditer(rb'\\template(?![a-z])', b), 50):
        t = b[m.end():m.end() + 6000].split(b'}')[0].decode('latin1')
        t = re.sub(r"\\'([0-9a-fA-F]{2})", lambda x: chr(int(x[1], 16)) if x[1].lower() != '5c' else '/', t)
        t = re.sub(r'\\u(-?\d{1,9}) ?\??', lambda x: chr(int(x[1]) % 65536), t).replace('\\\\', '/')
        if far_address(re.sub(r'\\\*|\\[a-zA-Z]{1,32}-?\d{0,10} ?|[{\r\n]', '', t)):
            add(r, 30, 'Office document loads a remote template/object from the internet when opened')
            break
    objs, more = rtf_objects(b)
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
        if b'\\objupdate' in b and any(x[1] in (WEB_OBJECT, EQUATION_TRAP) for x in sub['reasons']):
            add(r, 25, 'the object in this document is loaded as soon as the document is opened, without a click')
    if more:
        incomplete(r, f'only the first {len(objs)} objects embedded in this document were opened')
    if unread:
        incomplete(r, f'{unread} object(s) embedded in this document could not be read, so they were not checked')
    merge_members(r, members)


MAIL_READ = 64 * MB


def _mail_name(part):
    """The file name of an attachment, as a mail program would show it."""
    try:
        name = part.get_filename() or ''
    except Exception:
        name = ''
    return _clean_mail_name(name)


def _clean_mail_name(name):
    import email.header
    if '=?' in name:
        try:
            name = str(email.header.make_header(email.header.decode_header(name)))
        except Exception:                                           # (a wrong name of an alphabet, or damaged)
            pass
    return re.sub(r'[\x00-\x1f!]', '', str(name).replace('\\', '/').rsplit('/', 1)[-1])[:200]


def _mail_message(r, raw, ctx, what, left):
    """An e-mail, or a web page saved in the same form, as Python reads it. None when it would take too much memory or time."""
    from email.feedparser import BytesFeedParser
    if raw.count(b'\n--') + raw.count(b'\r--') > 20000:       # each part takes memory, so the mail is not read at all
        incomplete(r, f'this {what} has too many parts to read, so {left}')
        return None
    # Fed a piece at a time: the reader compares every line with every part that is still open, so a small mail with
    # hundreds of parts inside each other could otherwise keep it busy for many minutes, past the time limit and Stop.
    reader = BytesFeedParser()
    for pos in range(0, len(raw), 16 * KB):
        if ctx_expired(ctx):
            incomplete(r, f'reading this {what} took too long, so {left}')
            return None
        reader.feed(raw[pos:pos + 16 * KB])
    return reader.close()


_MAIL_PART = re.compile(rb'(?:\A|\r\n?|\n)--')
_MAIL_BLANK = re.compile(rb'(?:\r\n|\n|\r(?!\n))[ \t]*(?:\r\n|\n|\r)')
_MAIL_LINE = re.compile(rb'[\w-]{1,60}[ \t]{0,20}:')
_MAIL_NAMED = re.compile(r'\b(file)?name(?:\*(\d{1,3}))?(\*)?\s{0,9}=\s{0,9}(?:"([^"]{0,999})"|([^;\s"]{1,999}))', re.I)


def _raw_mail_parts(raw, ctx):
    """The parts of a mail, taken from its text with as few demands as possible: (name, contents) of each that has a name or an
    encoding. Mail programs forgive much that is wrong in a mail (a line that is no header, a second boundary, a comment
    behind "base64"), and each of them other things, while Python's reader then finds no attachment at all."""
    import base64
    import quopri
    import urllib.parse
    cuts = [m.start() for m in itertools.islice(_MAIL_PART.finditer(raw), 5000)] + [len(raw)]
    for i, end in zip([0] + cuts, cuts):
        if ctx_expired(ctx):
            return
        part, at = raw[i:end], 0
        for _ in range(9):                                          # (a "blank" line with a space in it may stand among the headers)
            while at < len(part) and part[at] in b'\r\n \t':
                at += 1
            m = _MAIL_BLANK.search(part, at)
            if not m:
                at = len(part)
                break
            at = m.end()
            if not _MAIL_LINE.match(part, at):
                break
        head, body = part[:min(at, 64 * KB)].decode('latin1'), part[at:]
        names = {True: {}, False: {}}
        for m in _MAIL_NAMED.finditer(head):
            v = m[4] if m[4] is not None else m[5]
            names[bool(m[1])].setdefault(int(m[2] or 0), urllib.parse.unquote(re.sub(r"^[\w-]{0,40}'[\w-]{0,40}'", '', v)) if m[3] else v)
        coded = re.search(r'encoding[^\n]{0,200}(?:\n[ \t][^\n]{0,200})?\b(base64|quoted-printable|(?:x-)?uue)', head, re.I)
        both = [x for x in (_clean_mail_name(''.join(v for _, v in sorted(names[k].items()))) for k in (True, False)) if x]
        name = next((x for x in both if ext_of(x) in DANGEROUS), both[0] if both else '')      # (two names: programs differ in which counts)
        if not (name or coded) or not body:
            continue
        if coded and coded[1].lower() == 'base64':
            text = re.sub(rb'[^A-Za-z0-9+/]', b'', body)
            body = base64.b64decode(text[:len(text) & ~3] + (text[len(text) & ~3:] + b'==')[:4] if len(text) % 4 > 1 else text[:len(text) & ~3])
        elif coded and coded[1].lower() == 'quoted-printable':
            body = quopri.decodestring(body)
        elif coded:                                                 # (Windows does without the first line)
            body = _uu_files((b'' if _UU_START.search(body) else b'begin 644 x\n') + body, ctx)[0][0][1]
        yield name, body


def _mail_leftovers(raw, known, ctx):
    """What is in a mail beyond the parts that the reader has found (known: their contents and names): parts it did not see or read
    otherwise, and files written into the text in the old way of Unix, which mail programs show as attachments."""
    starts, out, texts = {}, [], [raw]
    for name, blob in known:
        starts.setdefault(blob[:24], []).append((name, blob))
        if b'begin ' in blob[:16 * MB] and blob[:2] != b'MZ':
            texts.append(blob)
    kinds = {ext_of(n) for n, _ in known}

    def new(name, blob):
        if ext_of(name) in DANGEROUS and ext_of(name) not in kinds:
            return True
        return bool(blob.strip()) and not any(x.startswith(blob.rstrip()) or blob.startswith(x) and len(blob) - len(x) < 9
                                              for _, x in starts.get(blob[:24], ()))
    found = list(_raw_mail_parts(raw, ctx))
    for t in texts:
        found += _uu_files(t, ctx)[0]
    for name, blob in found:
        if new(name, blob):
            out.append((name or f'hidden part {len(out) + 1}', blob))
            starts.setdefault(blob[:24], []).append((name, blob))
    return out


# What a browser never puts into a saved page: programs, scripts for Windows, shortcuts, archives and documents
_NOT_OF_A_PAGE = {'pe', 'lnk', 'zip', '7z', 'rar', 'cab', 'iso', 'disk', 'ole', 'rtf', 'onenote', 'chm', 'class',
                  'access'}


def analyze_saved_page(r, data, ctx, depth):
    """A web page saved as one file (.mht). Browsers write the page and its scripts in an encoded form there, in which no rule
    finds anything. They are decoded and rated like a page of their own, and files that do not belong in a page like attachments."""
    import urllib.parse
    raw = bytes(data[:16 * MB])
    if b'content-type:' not in raw[:16 * KB].lower():
        return
    left = 'the page in it was not checked'
    if depth > MAX_NEST:
        incomplete(r, 'files are nested too deep here, so ' + left)
        return
    files, pages, known = [], 0, []
    try:
        msg = _mail_message(r, raw, ctx, 'saved web page', left)
        for k, part in enumerate(msg.walk() if msg is not None else ()):
            if k >= 5000 or ctx_expired(ctx):
                incomplete(r, 'not every part of this saved web page was checked (time/size limit)')
                break
            if part.is_multipart():
                continue
            ctype, coded = part.get_content_type(), str(part.get('Content-Transfer-Encoding') or '').strip().lower()
            page, code = ctype in ('text/html', 'application/xhtml+xml', 'image/svg+xml'), 'javascript' in ctype or 'ecmascript' in ctype
            known.append((_mail_name(part), part.get_payload(decode=True) or b''))
            if ctype == 'text/css' or page and coded not in ('base64', 'quoted-printable'):      # (a plain one was rated already)
                continue
            blob = known[-1][1]
            ctx['budget'] -= len(blob)
            if page or code:
                pages += 1
                if pages > 400:                             # (a page can hold very many frames and scripts)
                    incomplete(r, 'only the first 400 pages and scripts in this saved web page were checked')
                    break
                if coded in ('base64', 'quoted-printable'):
                    analyze_web(r, b'<script>' + blob + b'</script>' if code else blob, 'a.svg' if 'svg' in ctype else 'a.html', ctx, depth)
                continue
            at = str(part.get('Content-Location') or '').strip()
            name = _mail_name(part) or re.sub(r'[\x00-\x1f!]', '', urllib.parse.unquote(re.split('[?#]', at)[0]).replace('\\', '/').rsplit('/', 1)[-1])[:200]
            if ext_of(name) in DANGEROUS or sniff(blob, name) in _NOT_OF_A_PAGE:
                files.append((name or f'part {k}', blob))
        for name, blob in _mail_leftovers(raw, known, ctx) if msg is not None else ():
            if ext_of(name) in DANGEROUS or sniff(blob, name) in _NOT_OF_A_PAGE:
                files.append((name, blob))
            elif b'<' in blob[:4096] and pages < 400:
                pages += 1
                analyze_web(r, blob, 'a.html', ctx, depth)
    except Exception:
        incomplete(r, 'this saved web page could not be read, so ' + left)
    if files:
        check_attached(r, [(n, lambda b=b: b) for n, b in files], ctx, depth)


_UU_START = re.compile(rb'(?:\A|\n)begin [0-7]{3,4} ([^\r\n]{1,255})\r?\n')


_UU_ANY = bytes((c - 32 & 63) + 32 for c in range(256))            # (a wrong character counts as some letter, as in mail programs)


def _uu_files(b, ctx):
    """The files written into a text in the old way of Unix: ([(name, contents)], whether all of it could be read)."""
    import binascii
    files, i, damaged = [], 0, False
    while (m := _UU_START.search(b, i)) and len(files) < 200 and not ctx_expired(ctx):
        out, i, done, wrong = [], m.end(), False, 0
        while i < len(b) and not done:
            end = b.find(b'\n', i) + 1 or len(b)
            line, i = b[i:end].rstrip(b'\r\n'), end
            done = line.rstrip() == b'end'
            if done or line in (b'', b'`', b' '):
                continue
            need = ((line[0] - 32 & 63) + 2) // 3 * 4               # (some writers put a letter for checking behind each line)
            if len(line) - 1 > need + 2 or len(line.rstrip()) - 1 < need - 60 or max(line[:1 + need]) > 96:
                damaged, wrong = True, wrong + 1
                done = wrong > 3
                continue
            size = line[0] - 32 & 63
            out.append(binascii.a2b_uu(bytes([need // 4 * 3 + 32]) + line[1:1 + need].translate(_UU_ANY))[:size])
        damaged = damaged or not done
        name = m[1].decode('utf-8', 'replace').replace('\\', '/').rsplit('/', 1)[-1]
        files.append((re.sub(r'[\x00-\x1f!]', '', name), b''.join(out)))
        i = max(i - 1, m.end())
    return files, not damaged and not _UU_START.search(b, i)


def analyze_uue(r, data, ctx, depth):
    """Files written as text in the old way of Unix (.uue). WinRAR and others open them like an archive."""
    files, whole = _uu_files(bytes(data[:MAIL_READ]), ctx)
    if not files or not whole or len(data) > MAIL_READ:
        incomplete(r, 'not everything in this .uue file could be read, so not all of it was checked')
    if files:
        check_attached(r, [(n, lambda d=d: d) for n, d in files], ctx, depth)


MAIL_BODY = 'text of the mail.html'


def analyze_eml(r, data, ctx, depth):
    """An e-mail saved as a file (.eml): its attachments, and those of any message forwarded inside it, are decoded
    in memory and checked like the files in an archive."""
    import mailtext
    todo, sealed, parts, known, raw, texts = [], False, 0, [], bytes(data[:MAIL_READ]), []
    try:
        msg = _mail_message(r, raw, ctx, 'e-mail', 'its attachments were not checked')
        if msg is None:
            return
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
            known.append((name, part.get_payload(decode=True) or b''))
            disp = str(part.get('Content-Disposition') or '').lower()
            if not name and (ctype.startswith('text/') and 'attachment' not in disp and sniff(known[-1][1], '') not in _NOT_OF_A_PAGE
                             or 'pkcs7' in ctype or 'pgp' in ctype):
                if ctype.startswith('text/'):
                    texts.append(_mail_text(part, known[-1][1]))
                continue                                    # the message itself, or a signature
            todo.append((name or f'attachment {len(todo) + 1}', part))
        todo = [(n, lambda p=p: p.get_payload(decode=True)) for n, p in todo]
        todo += [(n, lambda x=x: x) for n, x in _mail_leftovers(raw, known, ctx)]
        mail_says(r, texts, mailtext.sender(msg), todo)
    except Exception:
        incomplete(r, 'this e-mail file could not be read, so its attachments were not checked')
        return
    if parts > 5000:
        incomplete(r, 'this e-mail has more than 5,000 parts; the rest were not checked')
    if sealed:
        incomplete(r, 'this e-mail is encrypted or sealed, so what it carries could not be checked')
    check_attached(r, todo, ctx, depth)


def _mail_text(part, blob):
    try:
        return blob.decode(part.get_content_charset() or 'utf-8', 'replace')
    except LookupError:                                  # a character set that Python does not know
        return blob.decode('latin1')


def mail_says(r, texts, about, todo):
    """Rates the text of a mail (mailtext.py). When it has a form, a script or the like in it, it is also rated like a page (added to todo)."""
    import mailtext
    cut = []
    for pts, why in dict.fromkeys(about + [y for x in texts for y in mailtext.links(x, cut)]):
        add(r, pts, why)
    if cut:
        incomplete(r, 'the text of this e-mail is too long, so not all of its links were checked')
    page = mailtext.page(texts)
    if page:
        todo.append((MAIL_BODY, lambda: page))


def check_attached(r, todo, ctx, depth):
    """Rates the files a mail, a calendar entry or a notebook carries. todo: (name, function that gives the contents)."""
    shown = [n for n, _ in todo if n != MAIL_BODY]
    r['details']['attachments'] = ', '.join(shown[:12]) + (' ...' if len(shown) > 12 else '') if shown else 'none'
    dangerous_names = [n for n, _ in todo if ext_of(n) in DANGEROUS]
    todo.sort(key=lambda x: (ext_of(x[0]) not in DANGEROUS, ext_of(x[0]) not in INTERESTING_EXT))
    members, unopened = [], []
    for k, (name, read) in enumerate(todo):
        if k >= 200 or ctx_expired(ctx):
            incomplete(r, f'{len(todo) - k:,} of {len(todo):,} attachments were not opened ' + ('(limit of 200)' if k >= 200 else '(time/size limit)'))
            break
        name_checks(r, name, 'attachment: ')
        try:
            blob = read()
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
        if (r['kind'] == 'eml' or r['details'].get('type') == 'e-mail saved by Outlook') and any(x[0] >= 15 and re.search(r'\b(?:password|login page|login form)\b', x[1]) for x in sub['reasons']):
            import mailtext
            if mailtext.LOGIN not in [x[1] for x in r['reasons']]:
                add(r, 30, mailtext.LOGIN)
    if unopened:
        incomplete(r, f'could not open the attachment "{unopened[0][:60]}"' + (f' and {len(unopened) - 1:,} more' if len(unopened) > 1 else ''))
    if dangerous_names:
        add(r, 5, f'contains {len(dangerous_names)} program/script file(s), e.g. {dangerous_names[0][:60]}')
    merge_members(r, members)


_MSG_STREAM = re.compile(r'__substg1\.0_(3707|3704|3703|3701|1000|1013|007d)(001f|001e|0102)', re.I)


def analyze_msg(r, data, ctx, depth):
    """A mail saved by Outlook (.msg, a Compound File): its attachments, also those of mails attached to it, are checked
    like those of an .eml. False when it is no such mail, or holds something that only analyze_ole looks at."""
    b = bytes(data[:OLE_READ])
    if u16_variant(b'__properties_version1.0') not in b:
        return False
    if depth > MAX_NEST:
        _incomplete(r, 'mails and archives are nested too deep here, so the attachments were not checked')
        return False
    at, missed = [], []
    got = ole_big_streams(b, 4000, missed=missed, small=True, want=lambda n, head: _MSG_STREAM.fullmatch(n), at=at)
    if not at:
        return False
    rows = [at[0][i:i + 128] for i in range(0, len(at[0]) - 127, 128)]
    title = lambda row: row[:max(0, struct.unpack_from('<H', row, 64)[0] - 2)].decode('utf-16-le', 'replace')
    home, todo = {}, [(0, None)]                # entry -> the folder it is in. The entries of a folder hang together as a tree
    todo = [(struct.unpack_from('<I', rows[0], 76)[0], 0)] if rows else []
    while todo:
        i, folder = todo.pop()
        if i >= len(rows) or i in home:
            continue
        home[i] = folder
        left, right, child = struct.unpack_from('<3I', rows[i], 68)
        todo += [(left, folder), (right, folder)] + ([(child, i)] if rows[i][66] == 1 else [])
    parts = {}
    for i, blob in zip(at[1:], got):
        m = _MSG_STREAM.fullmatch(title(rows[i]))
        if i in home and m:
            what, form = m[1], m[2].lower()
            parts.setdefault(home[i], {})[what.lower()] = blob if what == '3701' else blob.decode(
                'utf-16-le' if form == '001f' else 'utf-8' if form == '0102' else 'cp1252', 'replace').strip('\0')
    files = []
    for p in parts.values():
        if '3701' in p:
            name = p.get('3707') or p.get('3704') or f'attachment {len(files) + 1}{p.get("3703", "")}'
            files.append((re.sub(r'[\x00-\x1f!]', '', name.replace('\\', '/').rsplit('/', 1)[-1])[:200], lambda d=p['3701']: d))
    if missed:
        incomplete(r, f'{len(missed):,} parts of this e-mail could not be read')
    r['details']['type'] = 'e-mail saved by Outlook'
    import mailtext
    from email.parser import HeaderParser
    about = [y for p in parts.values() if '007d' in p for y in mailtext.sender(HeaderParser().parsestr(p['007d'][:200_000].lstrip()))]
    texts = [p[k] for p in parts.values() for k in ('1000', '1013') if k in p]
    had = bool(files)
    mail_says(r, texts, about, files)
    check_attached(r, files, ctx, depth)
    # (an attached mail and an embedded object are both a folder of their own; only the mail has properties of its own)
    objects = [i for i, row in enumerate(rows) if i in home and row[66] == 1 and title(row).lower() == '__substg1.0_3701000d']
    return had and all(any(home.get(k) == i and title(rows[k]) == '__properties_version1.0' for k in range(len(rows)))
                               for i in objects[:50])


_ICS_FILE = re.compile(rb'^ATTACH(;[^:\r\n]{0,2000}):([A-Za-z0-9+/=]{8,})', re.I | re.M)


def analyze_ics(r, data, ctx, depth):
    """Outlook and other calendars take over the files in a calendar entry as its attachments."""
    import base64
    text = re.sub(rb'\r?\n[ \t]', b'', bytes(data[:ICS_READ]))             # long lines are folded
    if len(data) > ICS_READ:
        incomplete(r, f'only the first {human(ICS_READ)} of this calendar file was read')
    todo = []
    for m in _ICS_FILE.finditer(text):
        if b'base64' in m[1].lower():
            name = re.search(rb'FILENAME="?([^";:]{1,200})', m[1], re.I)
            todo.append((os.path.basename(name[1].decode('utf-8', 'replace').replace('\\', '/')) if name else f'attachment {len(todo) + 1}',
                         lambda d=m[2]: base64.b64decode(d + b'=' * (-len(d) % 4))))
    if todo:
        if depth > MAX_NEST:
            _incomplete(r, 'nested too deep, so the attachments were not checked')
        else:
            check_attached(r, todo, ctx, depth)


_ONE_FILE = bytes.fromhex('e716e3bd65261145a4c48d4d0b7a9eac')        # begins an attached file or a picture
_ONE_ENDING = re.compile(rb'\.\0((?:[a-z0-9-]\0){2,20})\0\0', re.I)         # (searched from the ending: any text is a run of letters)
_ONE_BEFORE = re.compile(rb'(?:[^\0-\x1f\\/:"<>|]\0){1,150}\Z')
ONE_FILES, ONE_NAMES = 200, 6


def onenote_files(r, data, ctx, depth):
    """The files attached to the pages of a notebook. Their names are kept elsewhere, so what does not show by itself what
    it is (a script) is read under every kind of name that is used in the notebook."""
    b = bytes(data[:ONE_READ])
    blobs, i = [], b.find(_ONE_FILE)
    while i >= 0:
        size = int.from_bytes(b[i + 16:i + 24], 'little')
        blob = b[i + 36:i + 36 + size] if 0 < size <= len(b) else b''
        if blob and blob[:4] not in (b'\x89PNG', b'\xff\xd8\xff\xe0', b'\xff\xd8\xff\xe1', b'GIF8', b'\x01\0\0\0'):
            blobs.append(blob)
        i = b.find(_ONE_FILE, i + 36 + len(blob))
    if not blobs:
        return
    if depth > MAX_NEST:
        _incomplete(r, 'nested too deep, so the attached files were not checked')
        return
    names = {}
    for m in _ONE_ENDING.finditer(b):
        ending = m[1].decode('utf-16-le').lower()
        if ending in INTERESTING_EXT and ending not in names:
            before = _ONE_BEFORE.search(b, max(0, m.start() - 300), m.start())
            names[ending] = (before[0].decode('utf-16-le', 'replace') if before else 'attachment') + '.' + ending
    names = sorted(names.values(), key=lambda n: ext_of(n) not in DANGEROUS)[:ONE_NAMES]
    members = []
    for k, blob in enumerate(blobs):
        if k >= ONE_FILES or ctx_expired(ctx):
            incomplete(r, f'{len(blobs) - k:,} files in this notebook were not checked (limit)')
            break
        ctx['budget'] -= len(blob)
        subs, plain = [], f'attachment {k + 1}'
        for n in [plain] if sniff(blob) != 'other' else [plain] + names:
            sub = new_result(r['path'] + '!' + n, len(blob))
            sub['name'] = n
            listed_hash(sub, blob)
            try:
                analyze_blob(sub, n, blob, ctx, depth + 1, size=len(blob))
            except Exception as e:
                sub['error'] = str(e)[:100]
            finalize(sub)
            subs.append(sub)
        members.append(worst_of(subs))
    merge_members(r, members)


# ----------------------------------------------------------------------------- dispatcher
MAX_NEST = 7                    # archives inside archives: zip, gz/bz2/xz, tar and ISO alike. (4 until 2026-12-29: a setup in a
                                # setup needs 5, see WSUSSCAN.cab in Microsoft's own vc_redist. Time and size have their own limits)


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
APP_SCRIPT_SECONDS = 4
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

# Install guides are full of the same commands. What is only the text of an element on a page (React's way to write
# <code>...</code>) is shown to people and not run, and a maker's own address (see _MAKERS_OWN) is no sign of harm.
_APP_SHOWN = re.compile(r'(\b(?:jsxs?|jsxdev|createelement)\)?\s{0,3}\(\s{0,3}["\'`](?:code|pre|kbd|samp|span|p|div)["\'`]\s{0,3},\s{0,3}'
                        r'(?:\{[^{}]{0,200}?\bchildren:|(?:null|\{\}),)\s{0,3})'
                        r'(?:"[^"\n]{0,600}"|\'[^\'\n]{0,600}\'|`[^`$\n]{0,600}`)(?=\s{0,3}[,})])')
_APP_MAKERS = re.compile(r'\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\s{1,5}(?:-(?:usebasicparsing|uri|useb)\s{1,5}){0,3}["\']?(?:\w{1,12}:\s{1,3})?'
                         + _MAKERS_OWN.pattern + _STAYS_THERE + r'[^\s"\'`|;$]{0,200}["\']?\s{0,5}(?:\w{1,12}:\s{1,3})?\|\s{0,5}(?:iex|invoke-expression)\b')


_APP_ALL = frozenset(_APP_WORDS + _APP_QUOTED + _APP_NEAR)


class AppCode:
    """Collects the signs in an app's code, fed to it a file or an archive at a time."""

    def __init__(self):
        self.words, self.near, self.near_left, self.cut = set(), [], APP_NEAR_MAX, False
        self.scrambled, self.names, self.compiled, self.marks = 0, set(), '', set()
        self.size, self.sha = 0, hashlib.sha256()
        self.known = {s: s.encode() for s in IOCS['strings'] | IOCS['domains'] if len(s) >= 10}
        self.does, self.time_left = {}, APP_SCRIPT_SECONDS

    def script(self, body):
        """One script of the app, by the rules for programs that fetch code or obey a stranger (fetchrun.py). Only what is serious counts:
        an app of this kind asks its own server for much."""
        import fetchrun
        import listeners
        import orders
        if self.time_left <= 0 or len(body) > 8 * MB or not (fetchrun.may(body) or listeners.may(body) or orders.may(body)):
            return
        start = time.perf_counter()
        text = body.decode('utf-8', 'replace')
        for pts, why in fetchrun.signs('js', text) + listeners.signs('js', text) + orders.signs('js', text):
            if pts >= 45:
                self.does[why] = max(pts, self.does.get(why, 0))
        fetchrun.forget()
        self.time_left -= time.perf_counter() - start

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
        here = words_in(t, _APP_ALL.union(self.known.values()), wide=False)
        self.words |= here.intersection(_APP_WORDS)
        for w in _APP_QUOTED:
            if w not in self.words and w in here and any(
                    x in t for x in (b'"%b"' % w, b"'%b'" % w, b'`%b`' % w, b'\\' + w, b'/' + w)):
                self.words.add(w)
        self.marks.update(s for s, b in self.known.items() if b in here)
        if t.count(b'_0x') >= 100:
            for m in re.finditer(rb'\b_0x[0-9a-f]{4,6}\b', t):
                self.scrambled += 1
                if len(self.names) < 1000:
                    self.names.add(m.group(0))
        spots = []
        for w in _APP_NEAR:
            i = t.find(w) if w in here else -1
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
        w, out = self.words, [(pts, why) for why, pts in self.does.items()]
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
        steals = len(out) - len(self.does)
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
            out.append((20, HIDDEN_ENCODED))
        run = _APP_SHOWN.sub(r'\1""', near)
        run = run, '\n'.join(_APP_JOINTS.sub(' ', x) for x in run.split('\n'))         # (also as {lead: 'irm', url: ..., tail: ...})
        if any(rule_hit(_APP_FETCH_RUN, _APP_MAKERS.sub(' ', x)) for x in run):
            out.append((20, 'has PowerShell download something from the internet and run it'))
        if self.scrambled >= 200 and len(self.names) >= 30:
            out.append((10, 'is partly scrambled on purpose, so that it cannot be read'))
        if self.compiled:
            out.append((10, f'is partly compiled ("{self.compiled[:60]}"), so Ellis cannot read it'))
        if self.marks:
            out.append((45, f'contains text found in malware samples ({", ".join(sorted(self.marks)[:3])})'))
        return out


def feed_packed(code, data, files, ctx):
    """Feeds the JavaScript in a program that brings its own engine for it (jspack.py). False when not all of it was read."""
    import jspack
    left = jspack.MOST_CODE
    for name, at, n in files:
        if name.endswith(jspack.UNREAD):
            code.compiled = code.compiled or name
            continue
        body = bytes(data[at:at + min(n, left)])
        if not jspack.readable(body):
            continue
        left -= len(body)
        if len(body) < n or not code.feed(body + b'\n', ctx):
            return False
        if n >= 40 and code.time_left > 0:
            code.script(body)
    return True


def debian_parts(data):
    """[(name, place, size)] of a package for Debian or Ubuntu (.deb), which also WSL installs; empty for everything else."""
    if bytes(data[:21]) != b'!<arch>\ndebian-binary':
        return []
    out, at = [], 8
    while at + 60 <= len(data) and len(out) < 20 and bytes(data[at + 58:at + 60]) == b'`\n':
        name, size = bytes(data[at:at + 16]).decode('latin-1').strip().rstrip('/'), bytes(data[at + 48:at + 58]).strip()
        if not size.isdigit():
            break
        out.append((name, at + 60, int(size)))
        at += 60 + int(size) + (int(size) & 1)
    return out


def debian_package(r, data, ctx, depth):
    """The two archives in such a package: one with the scripts that the installation runs as the administrator, one with the files."""
    subs = []
    for name, at, size in debian_parts(data):
        if '.tar' not in name:
            continue
        if depth >= MAX_NEST or ctx_expired(ctx) or at + size > len(data):
            incomplete(r, 'not everything in this package was checked (limit)')
            break
        body = bytes(data[at:at + size])
        ctx['budget'] -= size
        sub = new_result(r['path'] + '!' + name, size)
        listed_hash(sub, body)
        analyze_blob(sub, name, body, ctx, depth + 1, size=size)
        finalize(sub)
        subs.append(sub)
    if subs:
        r['details']['package'] = 'for Debian or Ubuntu'
        merge_members(r, subs)


MOST_CARRIED = 400                              # (the most that an honest one had was 163)
_NO_SCRIPT = {'md', 'xml', 'json', 'xaml', 'baml', 'css', 'html', 'htm', 'svg', 'cs', 'vb', 'resx', 'xsd', 'config', 'sql', 'xslt', 'rtf', 'resources'}


def inside_dotnet(r, data, ctx, depth):
    """The scripts and programs that a .NET program carries inside itself (netfiles.py) -> [results]; only the serious ones, as many honest
    programs carry a library of somebody else."""
    import netfiles
    subs, n, seen = [], 0, set()
    files, scripts = netfiles.read(data) if depth < MAX_NEST else ([], [])
    if len(files) >= netfiles.MOST_FILES or len(scripts) >= netfiles.MOST_SCRIPTS:
        incomplete(r, 'not every file inside this program was checked (too many)')
    parts = [(f'script {k}.ps1', x.encode('utf-8', 'replace')) for k, x in enumerate(scripts, 1)]
    if scripts and ext_of(r['name']) != 'dll':
        r['details']['made with'] = 'PowerShell, from a script'
    files = {(at, size): name for name, at, size in files}
    plain = {k for k, name in files.items() if ext_of(name) in SCRIPT or bytes(data[k[0]:k[0] + 2]) == b'MZ'}
    # Those that were packed or disguised come first: few programs have any, and a heap of harmless files must not push them past the limit.
    parts = [(name, (*k, 0)) for k, name in files.items() if k not in plain] + parts + [(files[k], k) for k in files if k in plain]
    for name, body in parts:
        if isinstance(body, tuple) and len(body) == 3:          # neither a script nor a program as it stands
            if n >= MOST_CARRIED or ctx_expired(ctx):
                incomplete(r, 'not every file inside this program was checked (time or size limit)')
                break
            (at, size, _), (body, how) = body, netfiles.opened(data, *body[:2])
            if not body:
                n += bool(how)
                kind = not how and ext_of(name) not in _NO_SCRIPT and netfiles.script_kind(data, at, size)
                if not kind:
                    continue
                name, body = f'{name}.{kind}', (at, size)
            if how in ('backwards', 'changed'):
                add(r, 45, 'carries a program that was made unrecognizable')
        if n >= MOST_CARRIED or ctx_expired(ctx):
            incomplete(r, 'not every file inside this program was checked (time or size limit)')
            break
        if isinstance(body, tuple):
            body = bytes(data[body[0]:body[0] + min(body[1], 64 * MB)])
        ctx['budget'] -= len(body)
        if (same := hashlib.sha256(body).digest()) in seen:     # (copies of one file are no way to reach the limit)
            continue
        seen.add(same)
        n += 1
        sub = new_result(r['path'] + '!' + name, len(body))
        listed_hash(sub, body)
        analyze_blob(sub, name, body, ctx, depth + 1, size=len(body))
        finalize(sub)
        if sub['score'] >= 45 or sub['known_malware']:
            subs.append(sub)
    return subs


def autoit_places(data, kind, ext):
    """[(start, end)] where a file can hold a script of AutoIt's: in a program a resource, or what lies right behind it."""
    import autoitfile
    mark = autoitfile.MARK
    if kind != 'pe':
        at = data.find(mark, 0, 64 * MB if ext == 'a3x' else 16 * MB)
        return [(at, min(len(data), at + 64 * MB))] if at >= 0 else []
    import addins
    try:
        found = addins.resources(data, resource_part(data))
    except struct.error:
        found = []
    out = [(start, start + size) for what, name, start, size in found if what == 10 and size > 40 and (
        name == 'SCRIPT' or bytes(data[start:start + len(mark)]) == mark)]
    end = pe_image_end(data)
    at = data.find(mark, end, end + 64 * KB) if 0 < end < len(data) else -1
    return list(dict.fromkeys(out))[:20] + ([(at, len(data))] if at >= 0 else [])


def autoit_scripts(r, data, kind, ext):
    """([script], True if nothing was left out) of a program made with AutoIt or of an .a3x file (autoitfile.py)."""
    places = autoit_places(data, kind, ext)
    if not places:
        return [], False
    import autoitfile
    scripts, whole, others = autoitfile.read(data, places)
    if scripts:
        r['details']['made with'] = 'AutoIt, from a script' + ('' if whole else ', of which not everything could be read')
    return scripts, whole and not others


def told_in_resources(r, data, ctx, depth):
    """The command that a setup made with IExpress or a self-extracting archive starts, and the script of a program made with AutoHotkey
    (addins.py) -> [results]."""
    import addins
    missed = []
    runs, scripts = addins.told(data, resource_part(data), missed)
    end = pe_image_end(data)
    runs += addins.after_unpacking(data, end) if end else []
    for x in runs:
        one = new_result('')
        analyze_command(one, x)
        finalize(one)
        if one['score'] >= 45:
            add(r, min(one['score'], 60), 'setup that runs a harmful command: ' + max(one['reasons'], key=lambda y: y[0])[1][:120])
    subs = []
    if scripts and depth < MAX_NEST:
        r['details']['made with'] = 'AutoHotkey, from a script'
    scripts = [('script.ahk', x) for x in scripts] + [('script.au3', x) for x in (autoit_scripts(r, data, 'pe', '')[0] if depth < MAX_NEST else ())]
    for name, body in scripts if depth < MAX_NEST else ():
        if ctx_expired(ctx):
            missed.append('')
            break
        ctx['budget'] -= len(body)
        sub = new_result(r['path'] + '!' + name, len(body))
        listed_hash(sub, body)
        analyze_blob(sub, name, body, ctx, depth + 1, size=len(body))
        finalize(sub)
        subs.append(sub)
    if missed:
        incomplete(r, 'not everything that this program keeps in its resources was checked (too much)', 0)
    return subs


def office_addin(r, data, ctx, depth):
    """An add-in for Excel or Word that is a program (.xll, .wll), and what it brings along packed (addins.py) -> [results]."""
    import addins
    subs, ext = [], ext_of(r['name'])
    if ext not in addins.EXTS:
        return subs
    add(r, 15, addins.ADDIN)
    missed = []
    for name, body in addins.carried(data, resource_part(data), missed):
        if ctx_expired(ctx) or depth >= MAX_NEST:
            incomplete(r, 'not everything packed in this add-in was checked (time or size limit)')
            break
        ctx['budget'] -= len(body)
        sub = new_result(r['path'] + '!' + name, len(body))
        listed_hash(sub, body)
        analyze_blob(sub, name, body, ctx, depth + 1, size=len(body))
        finalize(sub)
        subs.append(sub)
    if missed:
        incomplete(r, f'{len(missed)} packed file(s) in this add-in could not be opened', 0)
    return subs


def packed_javascript(r, data, ctx, depth):
    """The author's own code in a program made from JavaScript, and the programs packed with it -> [results]."""
    import jspack
    maker, files = jspack.files(data, resource_part(data))
    if not files:
        return []
    code = AppCode()
    r['details']['made with'] = f'{maker}, from JavaScript'
    if not feed_packed(code, data, files, ctx):
        incomplete(r, 'not all of the JavaScript in this program was checked (time or size limit)')
    app_code_reasons(r, code, 'this program\'s JavaScript')
    subs, programs = [], [x for x in files if x[2] >= 64 and is_program_start(bytes(data[x[1]:x[1] + 20]))]
    for name, at, n in programs:
        if len(subs) >= ADDONS or ctx_expired(ctx) or depth >= MAX_NEST or n > 64 * MB:
            incomplete(r, 'not every program packed with the JavaScript was checked (time or size limit)')
            break
        body = bytes(data[at:at + n])
        ctx['budget'] -= n
        sub = new_result(r['path'] + '!' + name, n)
        listed_hash(sub, body)
        analyze_blob(sub, name, body, ctx, depth + 1, size=n)
        finalize(sub)
        subs.append(sub)
    return subs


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
        four, outer, inner, length = struct.unpack('<4I', bytes(data[:16]))     # a slice of a map can fail safely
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
    code, members, skipped, room, files = AppCode(), [], 0, _Room(ctx=ctx), asar_files(data)
    if not feed_archive(code, data, ctx, files):
        incomplete(r, 'the time ran out before all of this app\'s code was read')
    if len(data) < size:
        incomplete(r, f'only the first {human(len(data))} of this app\'s code was checked', LARGE)
    elif files is None:
        incomplete(r, 'the list of files in this Electron archive could not be read')
    for name, off, n in files or []:
        ext = ext_of(name)
        if n < 64 or not (is_program_start(bytes(data[off:off + 20])) or ext in INTERESTING_EXT - WEB - {'js', 'mjs', 'cjs'}):
            continue
        if off + n > len(data):
            if len(data) >= size:
                incomplete(r, 'files in this Electron archive lie outside it')
            continue
        full = not room.take(n, name)
        if ctx_expired(ctx) or full and not room.may_look(name, n):
            skipped += 1
            continue
        body = bytes(data[off:off + min(n, 64 * MB)])
        if full and not room.starts_something(name, body):
            skipped += 1
            continue
        ctx['budget'] -= len(body)
        sub = new_result(r['path'] + '!' + name, n)
        if len(body) >= n:
            listed_hash(sub, body)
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
        out = []
        for p in files:
            st = os.stat(p)
            key = _cache_key(st, p)
            if not key[4]:                      # nothing would show that it was rewritten, so what is in it counts
                key[4] = _content(p, st)
                if not key[4]:
                    return None
            out.append((p, key))
        return hashlib.sha256(repr(out).encode('utf-8', 'replace')).hexdigest()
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
# A byte that JavaScript allows only in a comment, a string or a pattern, before anything that could start one of these.
# Node runs a file with a zero byte in its first comment, whatever the file is called.
_NOT_SCRIPT = re.compile(rb'[^\x00-\x08\x0e-\x1f\x7f/"\'`<#-]*[\x00-\x08\x0e-\x1f\x7f]')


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
    # The app's own scripts first, then the small ones of the packages it uses
    for name, off, n in sorted((x for x in files or [] if ext_of(x[0]) in ('js', 'cjs', 'mjs') and 40 <= x[2] <= 8 * MB),
                               key=lambda x: ('node_modules' in x[0], x[2])):
        if code.time_left <= 0 or ctx_expired(ctx):
            break
        code.script(bytes(data[off:off + n]))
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
        if len(body) >= size:
            listed_hash(sub, body)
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
        names = {id(sub): name for name, sub in self.risky}
        for sub in _counting(sorted((sub for _, sub in self.risky), key=lambda x: -x['score'])):
            name = names[id(sub)]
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


_ASAR_SEALS = re.compile(rb'\[\{"file":"[^\]\0]{10,8000}\}\]')


def asar_seals(exe):
    """{'resources\\app.asar': SHA-256 of its list of files}, as electron-builder and others write it among the resources of
    the program. A signature of the program then speaks for the code as well: the list has the SHA-256 of every file."""
    try:
        with open_shared(exe) as f:
            m = file_content(f)
            try:
                lo, hi = resource_part(m)
                b = bytes(m[lo:min(hi, lo + 64 * MB)])
            finally:
                if not isinstance(m, bytes):
                    m.close()
        found = _ASAR_SEALS.findall(b) if 'ELECTRONASAR'.encode('utf-16-le') in b else []
        if len(found) != 1:
            return {}
        return {os.path.normpath(x['file']).lower(): x['value'].lower() for x in json.loads(found[0]) if x['alg'].upper() == 'SHA256'}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}


def asar_as_sealed(data, seal, ctx):
    """Is this archive exactly the one the seal was made of? None if not, or if anything in it is not covered. Otherwise
    {'lib\\x.js': SHA-256} of the files that belong to it but lie beside it, in app.asar.unpacked."""
    try:
        outer, length = struct.unpack('<4I', bytes(data[:16]))[1::2]
        head = bytes(data[16:16 + length])
        if not seal or length > ASAR_HEADER or hashlib.sha256(head).hexdigest() != seal:
            return None
        base, apart, ranges, todo = 8 + outer, {}, [], [('', json.loads(head))]
        while todo:
            pre, node = todo.pop()
            for name, x in node['files'].items():
                if 'files' in x:
                    todo.append((pre + name + '\\', x))
                    continue
                if 'link' in x:
                    return None
                want = x['integrity']['hash'].lower() if x['integrity']['algorithm'].upper() == 'SHA256' else ''
                if x.get('unpacked'):
                    apart[(pre + name).lower()] = want
                    continue
                a = base + int(x['offset'])
                b, h = a + int(x['size']), hashlib.sha256()
                if not base <= a <= b <= len(data) or out_of_time(ctx):
                    return None
                for pos in range(a, b, 16 * MB):
                    h.update(data[pos:min(b, pos + 16 * MB)])
                if h.hexdigest() != want:
                    return None
                ranges.append((a, b))
        return None if any(not _blank(data, a, b) for a, b in _gaps(ranges, base, len(data))) else apart
    except (struct.error, ValueError, OverflowError, TypeError, KeyError, AttributeError, RecursionError):
        return None


def _says_nothing(rel, body, ctx):
    """Whether a script beside the sealed code of an Electron app leaves the seal of that code as it is: a small one without a
    single one of the telling words, so none of the signs come from it, and not where Electron itself starts code
    (resources\\app, resources\\app.asar.unpacked). Anywhere else only the sealed code can load it."""
    parts = rel.lower().replace('/', '\\').split('\\')
    if len(parts) < 2 or parts[0] == 'app' or any(x.endswith(('.asar', '.unpacked')) for x in parts) or len(body) > MB:
        return False
    x = AppCode()
    return x.feed(_as_utf8(body), ctx) and not (x.words or x.near or x.scrambled or x.marks or x.cut)


def electron_checks(r, path, ctx):
    """The code next to an Electron program on the disk. Its signs are added to the program: that is what runs it."""
    r['app_keys'] = app_code_keys(path)                 # before reading: see cache_put
    places = app_code_places(path)
    files, whole = _app_files(places, APP_FILES)
    code, addons, unread, used = AppCode(), AddOns(ctx), int(not whole), set()
    seals, apart = asar_seals(path), {}
    sealed, top = bool(seals), os.path.dirname(path)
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
                    m = file_content(f)
                    try:
                        packed = asar_files(m)
                        unread += (packed is None) + (not feed_archive(code, m, ctx, packed))
                        for name, off, k in packed or []:
                            if k >= 64 and m[off:off + 2] == b'MZ' and ext_of(name) != 'exe':
                                addons.look(f'{short}\\{name}', bytes(m[off:off + min(k, 64 * MB)]), k)
                        more = asar_as_sealed(m, seals.get(os.path.relpath(p, top).lower()), ctx) if sealed else None
                        sealed = more is not None
                        apart.update((f'{p}.unpacked\\{x}'.lower(), h) for x, h in (more or {}).items())
                    finally:
                        if not isinstance(m, bytes):
                            m.close()
                elif ext != 'asar':
                    head = f.read(1024)
                    script = b'\0' not in head or not _NOT_SCRIPT.match(head) or head[:2] in _UTF16_MARKS
                    if head[:2] == b'MZ':
                        if ext != 'exe':
                            addons.look(short, head + f.read(max(0, min(n, 64 * MB) - len(head))), n, p)
                            f.seek(len(head))
                        if not script:
                            continue
                    if ext == 'jsc' and len(head) == 1024:
                        code.compiled = code.compiled or os.path.basename(p)
                    if ext not in APP_CODE_EXT and not script:
                        continue                        # a picture, a font: Node cannot run it as code
                    body = head + f.read(max(0, min(n, 64 * MB) - len(head)))
                    if sealed and apart.get(p.lower()) != hashlib.sha256(body).hexdigest():
                        sealed = _says_nothing(p[len(res) + 1:], body, ctx)
                    unread += not code.feed(_as_utf8(body), ctx)
                    if ext in ('js', 'cjs', 'mjs'):
                        code.script(_as_utf8(body))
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
    if sealed and not unread and not code.marks:
        r['app_sealed'] = r['app_code']
        r['details']['app code'] += ' - unchanged: its fingerprint is in the program file'
    addons.reasons(r, code)
    if r['app_code'] >= 20 and r['sha256']:
        r['allow_id'] = hashlib.sha256(f'{r["sha256"]} {code.sha.hexdigest()}'.encode()).hexdigest()


def allow_id(r):
    """What an Allow is remembered by: the file's SHA-256. Every app made with the same Electron can have the very same
    program file, so when the app's own code has serious signs, the code is part of it."""
    return (r or {}).get('allow_id') or (r or {}).get('sha256') or ''


ARCHIVE_KINDS = 'zip', 'gz', 'bz2', 'xz', 'tar', 'iso', '7z', 'rar', 'cab', 'ole'
LIBARCHIVE = '7z', 'rar', 'zst', 'cpio', 'lha', 'xar'         # opened with Windows' own tar.exe
DRESSED_EXT = (SCRIPT | SCRIPT_MORE | WEB | {'url', 'website'}) - {'jar', 'chm'}
READ_CAPS = {'script': SCRIPT_READ, 'urlfile': SCRIPT_READ, 'class': 4 * MB, 'lnk': 2 * MB, 'web': 16 * MB, 'pdf': 16 * MB,
             'chm': 64 * MB, 'ole': OLE_READ, 'onenote': ONE_READ, 'access': 64 * MB, 'rtf': RTF_READ, 'eml': MAIL_READ}


# What stands in front of a remark that fills a line, by the ending of the script
_REMARK = {**dict.fromkeys(('ps1', 'psm1', 'py', 'pyw', 'rb', 'pl', 'sh', 'bash'), r'#(?![>!])'), 'bat': r'@?(?:rem\b|::)', 'cmd': r'@?(?:rem\b|::)', 'vbs': "(?:'|rem\\b)",
           **dict.fromkeys(('js', 'mjs', 'cjs', 'jse', 'ts', 'mts', 'cts'), '//'), 'php': '(?://|#)', 'lua': '--', 'ahk': ';', 'au3': ';', **dict.fromkeys(('wsf', 'hta', 'html', 'htm', 'xhtml', 'xht', 'shtml', 'svg'), '')}
_LONG, _PIECE, _SHARED = 250 * KB, 200 * KB, 16 * KB      # some rules look at the whole of a short script only, or at its first 20,000 lines
_FAR_ON = 7 * MB                                          # and of a whole program in one file at the first 8 MB


def without_filler(text, ext):
    """A script without empty lines, lines that are only a remark, lines that come again and again, and long runs of spaces."""
    text = re.sub(r'[ \t]{200,}', ' ', text.replace('\r\n', '\n').replace('\r', '\n'))
    mark = _REMARK[ext]
    text = re.sub(r'(?mi)^[ \t]*+(?:' + (mark + r'[^\n]*+' if mark else '') + r')?(?:\n|\Z)', '', text)
    seen, out = {}, []
    for line in text.split('\n'):
        if len(line) >= 20:
            seen[line] = n = seen.get(line, 0) + 1
            if n > 3:
                continue
        out.append(line)
    return '\n'.join(out)


def behind_filler(r, data, name, ctx, depth, kind):
    """Rates a long script once more, without what only fills it or piece by piece, as some rules stop after so many letters or lines.
    Counts only when one piece is High by itself: what is spread over a large program says little."""
    ext = ext_of(name)
    if ext not in _REMARK or ctx.get('piece') or len(data) < 20_000 or (len(data) < _LONG and bytes(data).count(b'\n') < 10_000) or \
            r['known_malware'] or sum(x[0] for x in r['reasons'] if x[0] > 0) >= 75:
        return
    text = get_text(data, 32 * MB, True)
    core = without_filler(text, ext)
    if len(core) < 0.7 * len(text):
        text, start = core, 0
    elif len(text) < _LONG:
        return
    else:
        start = _FAR_ON if big_program(ext, text.lower()) else 0
    best, step = None, _PIECE if start == 0 else 4 * MB
    for i in range(start, max(len(text) - _SHARED, start + 1), step - _SHARED):
        part = text[i:i + step]
        if not part.strip():
            continue
        if out_of_time(ctx):
            incomplete(r, 'not all of the script code in this file was checked (time limit)')
            break
        sub = new_result(r['path'])
        analyze_blob(sub, name, part.encode('utf-8', 'surrogatepass'), {**ctx, 'piece': True}, depth, kind=kind)
        finalize(sub)
        if sub['score'] >= 45 and (not best or sub['score'] > best['score']):
            best = sub
    if best:
        have = {x[1] for x in r['reasons']}
        for pts, why, hard in best['reasons']:
            if pts > 0 and why not in have:
                add(r, pts, why, hard)
        r['known_malware'] = r['known_malware'] or best['known_malware']


FAR_PIECE, FAR_MAX = 64 * KB, 8 * MB
_FAR_WORDS = tuple(x.encode() for x in 'new-object invoke- frombase64 add-type'.split())
_FAR_WEB = tuple(x.encode() for x in '<script createobjecturl mssave http-equiv javascript:'.split())
_FAR_COMMANDS = tuple(x.encode() for x in 'del erase rd rmdir format taskkill attrib takeown icacls copy start iex'.split())
_FAR_COMMAND = re.compile(rb'(?<![\w-])(?:' + b'|'.join(_FAR_COMMANDS) + rb')\s{1,9}["/%$(\\-]|\|\s{0,9}iex\b')


def far_text(data, cap, web=False, ctx=None):
    """(what is worth reading of a very large text behind its first `cap` bytes, was all of it looked at). Windows runs a script of any
    size, so 40 MB of remarks in front of it would hide everything. The rest is searched in pieces of 64 KB: those that name a shell
    or start something, with the pieces around them, and the end."""
    first, last, keep, whole = max(0, cap // FAR_PIECE - 1), (len(data) - 1) // FAR_PIECE, set(), True
    for i in range(first, last + 1):
        if not i % 16 and out_of_time(ctx):
            whole = False
            break
        low = bytes(data[max(0, i * FAR_PIECE - 512):(i + 1) * FAR_PIECE]).replace(b'\0', b'').lower()
        if _starts_something(low) or any(w in low for w in (_FAR_WEB if web else _FAR_WORDS)) or not web and _FAR_COMMAND.search(low):
            keep.update((i - 1, i, i + 1))
    keep = sorted(i for i in keep | {last - 1, last} if first <= i <= last)
    most = FAR_MAX // FAR_PIECE
    if len(keep) > most:
        keep, whole = keep[:most // 2] + keep[-most // 2:], False
    return b''.join(bytes(data[i * FAR_PIECE:(i + 1) * FAR_PIECE]) for i in keep), whole


def _read_far(r, name, data, cap, ctx, depth, kind):
    """Rates what far_text finds. Returns whether all of the file was looked at."""
    text, whole = far_text(data, cap, kind == 'web', ctx)
    if not text or len(text) > cap or out_of_time(ctx):          # (more than the limit would come back here for ever)
        return False
    sub = new_result(r['path'], len(text))
    sub['name'] = r['name']
    analyze_blob(sub, name, text, ctx, depth, kind=kind)
    said = {t for _, t, _ in r['reasons']}
    for p, t, h in sub['reasons']:
        if p > 0 and t not in said:
            add(r, p, t, h)
    return whole


def _script_key(data, name):
    """What the rating of a script inside an archive depends on: its bytes, its name, and what a build makes of it. A package of templates brings
    the same library a dozen times, in as many folders."""
    import coderules
    return hashlib.sha256(data).digest(), name.replace('\\', '/').rpartition('/')[2].lower(), coderules.build_kind(name)


def _as_it_is(r):
    """A copy of what is known of a file, without the folder it is in."""
    return {k: v.copy() if isinstance(v, (list, dict, set)) else v for k, v in r.items() if k != 'path'}


def analyze_blob(r, name, data, ctx, depth, path=None, size=None, kind=None):
    size = len(data) if size is None else size
    kind = kind or sniff(data, name)
    r['kind'] = kind
    if kind in ('zip', 'gz', 'bz2', 'xz', 'lzma', 'tar', 'iso', 'eml', 'asar') and depth > MAX_NEST:
        bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        return
    ext, pdf_whole = ext_of(name), False
    if ext == 'pdf' and kind == 'other' and _PDF_OBJ_START.search(bytes(data[:16 * MB])):
        kind = r['kind'] = 'pdf'                # no mark where it belongs, but some readers open it all the same
    name_checks(r, name)
    if kind == 'pe' and ext and ext not in PE_OK_EXT and not (ext == 'fon' and old_format(data)):
        if ext in LOOKS_HARMLESS:
            add(r, 40, f'is really a program disguised as a .{ext} file', True)
        else:
            add(r, 10, f'is a program with an unusual extension (.{ext})')
    if kind in ('zip', 'rar', '7z') and ext in LOOKS_HARMLESS - {'docx', 'xlsx', 'pptx'}:
        add(r, 15, f'is really an archive disguised as a .{ext} file')
    truncated = len(data) < size
    if kind == 'pe':
        analyze_pe(r, data, size, truncated, packed_in=not path)
        if ctx.get('aegis', True) and not truncated:
            aegis_check(r, data, size, path)
        installer_payloads(r, data, kind, ctx, depth, truncated)
        if not path and not truncated:
            packed_signature(r, data, ctx.get('downloaded', False))
    elif kind == 'zip':
        src = open_shared(path) if path else io.BytesIO(bytes(data))
        with src:
            analyze_zip(r, src, name, ctx, depth, len(data) if truncated and not path else 0)
    elif kind in ('gz', 'bz2', 'xz', 'lzma'):
        analyze_stream(r, data, kind, name, ctx, depth, path)
    elif kind == 'tar':
        src = open_shared(path) if path else io.BytesIO(bytes(data))
        with src:
            analyze_tar(r, src, ctx, depth, partial=truncated, packed=size)
    elif kind == 'asar':
        analyze_asar(r, data, size, ctx, depth)
    elif kind == 'iso':
        analyze_iso(r, data, ctx, depth, truncated)
    elif kind == 'cab' and path and os.path.isfile(TAR_EXE):
        analyze_cab(r, path, ctx, depth)
    elif kind in LIBARCHIVE and path and os.path.isfile(TAR_EXE):
        analyze_libarchive(r, path, kind, ctx, depth)
    elif kind in LIBARCHIVE + ('cab',) and not path and not truncated and _from_copy(r, data, kind, ctx, depth):
        pass
    elif kind in LIBARCHIVE + ('cab',):
        r['details']['note'] = (f'{kind.upper()} inside another archive is not opened; Ellis checks it once you extract it'
                                if not path or IS_WINDOWS else
                                f'{kind.upper()} contents need bsdtar (on Linux, install libarchive-tools)')
        add(r, 10, f'contains a {kind.upper()} archive that could not be checked from here')
        _incomplete(r, f'{kind.upper()} contents were not checked')
    elif kind == 'disk':
        analyze_disk(r, data, ctx, depth, truncated)
    elif kind == 'rawdisk':
        analyze_disk(r, data, ctx, depth, truncated, raw=True)
    elif kind == 'wim':
        analyze_wim(r, data, ctx, depth, truncated)
    elif kind == 'rtf':
        analyze_rtf(r, data, ctx, depth)
    elif kind == 'eml':
        analyze_eml(r, data, ctx, depth)
    elif kind == 'lnk':
        analyze_lnk(r, data, ctx)
    elif kind == 'ole':
        if ext in OFFICE or ext in ('msi', 'msp', 'mst') or not analyze_msg(r, data, ctx, depth):
            analyze_ole(r, data, name, ctx)
            if ext not in ('msi', 'msp', 'mst'):
                dropped_files(r, data, ctx, depth)
        if ext_of(name) in ('msi', 'msp', 'mst'):
            installer_payloads(r, data, kind, ctx, depth, truncated)
    elif kind == 'pdf':
        pdf_whole = analyze_pdf(r, data, ctx, depth) and not truncated
    elif kind == 'onenote':
        analyze_onenote(r, data)
        onenote_files(r, data, ctx, depth)
    elif kind == 'chm':
        analyze_chm(r, data, ctx, depth)
    elif kind == 'mso':
        analyze_mso(r, data, ctx)
    elif kind == 'access':
        analyze_access(r, data, ctx, truncated)
    elif kind == 'web':
        analyze_web(r, data, name, ctx, depth)
        if ext == 'hta':                                # (runs as a program; what a page in a browser builds: webcode.py)
            carried_files(r, data, name, [], ctx, depth)
    elif kind in ('script', 'urlfile'):
        copy = None if path or len(data) < 2000 else _script_key(data, name)
        before, had = copy and _as_it_is(r), ctx.setdefault('same scripts', {}).get(copy)
        if had and had[0] == before:
            r.update(_as_it_is(had[1]))
        else:
            carried_files(r, data, name, analyze_script(r, data, name, ctx), ctx, depth)
            if copy and not out_of_time(ctx):
                new = {k: v for k, v in _as_it_is(r).items() if k not in before or before[k] != v}
                if 'members' not in new:                # (they say in which folder they were found)
                    ctx['same scripts'][copy] = before, new
        if ext == 'lua' and bytes(data[:3]) in (b'\x1bLu', b'\x1bLJ'):       # Lua's and LuaJIT's compiled form
            unread_code(r, name)
    elif ext == 'pyc' and kind not in ('pe', 'zip') and bytes(data[2:4]) == b'\r\n':
        import pypack                                   # (its names and texts can be read, what it does with them cannot: it stays "compiled")
        try:
            found = python_code(bytes(data[:pypack.CODE_MAX]), 313, name, ctx)[0]
            if sum(x[0] for x in found) >= 45:          # (a library and its tests unpack and start all kinds of things)
                for pts, why, hard in found:
                    add(r, pts, why, hard)
        except (pypack.Bad, struct.error):
            pass
    elif kind == 'class':
        import javacode
        for pts, why in javacode.signs(bytes(data[:4 * MB]), ctx):
            add(r, pts, why)
        b = bytes(data[:4 * MB]).lower()
        for pts, text, needles, need, hard in JAR_RULES:
            if sum(1 for x in needles if x in b) >= need:
                add(r, pts, text, hard)
    elif ext in ('txt', 'md', 'log') and size < 4 * MB:
        t = get_text(data, 1 * MB)
        import webcode
        if rule_hit(CLICKFIX_RULE, t) and not webcode.about_the_trick(t):       # ClickFix instructions saved as text
            add(r, 20, 'text tells you to paste a command into Win+R or a terminal (ClickFix scam)')
    if kind == 'other' or ext == 'a3x' and kind != 'pe':
        scripts, whole = autoit_scripts(r, data, kind, ext)
        for x in scripts:
            ctx['budget'] -= len(x)
            carried_files(r, x, name + '.au3', analyze_script(r, x, name + '.au3', ctx), ctx, depth)
        if whole and ext == 'a3x':
            r.pop('unread_code', None)                  # (all of it was read, and its checksums are right)
    if kind == 'other' and ext not in DRESSED_EXT:
        written_as_text(r, data, name, ctx, depth)
        script_as_text(r, data, name, ctx, depth)
    if kind in ('web', 'other') and ext in OFFICE | {'mht', 'mhtml', 'xml'}:
        packed_macros(r, data, ctx)
        officeways.flat(r, get_text(data, 16 * MB, True), ext in OFFICE, ctx)
        if ext[:3] == 'fod' or ext == 'xml' and b'opendocument' in bytes(data[:4 * KB]):
            odf_macros(r, [get_text(data, 16 * MB, True)], ctx)
    if ext in ('mht', 'mhtml') and kind == 'web':
        analyze_saved_page(r, data, ctx, depth)
    if bytes(data[:4]) == b'\x78\x9f\x3e\x22':            # winmail.dat, also one whose last attachment makes the whole look like a zip
        if depth > MAX_NEST:
            bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        else:
            import tnef
            r['details']['type'] = 'attachments packed by Outlook (winmail.dat)'
            files, whole = tnef.files(bytes(data[:MAIL_READ]))
            if not whole or len(data) > MAIL_READ:
                incomplete(r, 'not everything in this winmail.dat could be read, so not all of it was checked', 0)
            if files:
                before = r['members']
                check_attached(r, [(n, lambda d=d: d) for n, d in files], ctx, depth)
                r['members'] = (r['members'] + before)[:50]
    if ext in ('uue', 'uu') and kind == 'other':
        if depth > MAX_NEST:
            bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        else:
            analyze_uue(r, data, ctx, depth)
    if ext in ('csv', 'tsv') and kind == 'other':
        dde_check(r, dde_cells(get_text(data, 8 * MB)), ctx)
    if ext == 'ipynb' and kind == 'other' and (truncated or size > BOOK_READ):
        incomplete(r, 'this notebook is too large to be checked', LARGE)
    elif ext in ('pth', 'ipynb') and kind == 'other' and not truncated and (code := python_inside(data, ext)):
        code = code.encode('utf-8', 'replace')
        carried_files(r, code, name + '.py', analyze_script(r, code, name + '.py', ctx), ctx, depth)
    if kind == 'other':
        analyze_loaded(r, data, name, ctx, depth)
    if ext == 'ics' and kind == 'other':
        analyze_ics(r, data, ctx, depth)
    if ext in LAUNCHER and kind not in ('pe', 'zip'):
        analyze_launcher_file(r, data, ext, ctx)
    if kind in ('other', 'web'):
        opened_file(r, data, name)
        ordered(r, data, name)
    if kind == 'other':
        debian_package(r, data, ctx, depth)
    web_door(r, data, name, ext, kind)
    if kind in ('other', 'web') and ext in ('xml', 'job', 'vsto', 'contact', 'iqy', 'jnlp', 'application', 'theme', 'themepack', 'inf', 'gradle', 'groovy') and size < 4 * MB:
        import oddfiles
        for pts, why in oddfiles.signs(ext, get_text(data, 4 * MB, True).lower()):
            add(r, pts, why)
    elif size >= 4 * MB and kind in ('other', 'web', 'script'):
        import oddfiles
        if ext == 'inf' and size < 32 * MB:
            for pts, why in oddfiles.signs(ext, get_text(data, 32 * MB, True).lower()):
                if why not in [x[1] for x in r['reasons']]:
                    add(r, pts, why)
        elif ext in oddfiles.EXTS:
            incomplete(r, 'only the start of this file was checked', 0)
    if kind == 'other' and ext in ('bas', 'vba', 'cls', 'frm'):                      # macros saved as text
        import macrocode
        text, whole = macrocode.core(get_text(data, 32 * MB, True))                  # (without the remarks that fill a very long one)
        if re.search(r'(?i)\b(?:sub|function)\b', text):
            rate_code(r, text, 'vbs', ctx)
            macro_signs(r, text.lower())
        if not whole or size > 32 * MB:
            incomplete(r, 'the macros in this file are too long, so not all of them were checked')
    if kind in ('other', 'web') and ext in ('iss', 'isl', 'nsi', 'nsh', 'nsis', 'wxs', 'wxi'):
        installer_source(r, data, ext, ctx)
    if kind in ('other', 'web') and (ext in HANDS_OVER or hands_a_shell(data, name)):
        handed_commands(r, data, name, ctx)
    if kind in ('other', 'web', 'script'):
        import addins
        if addins.start_of_discord(path or name, data):
            add(r, 45, addins.DISCORD)
        started_by_itself(r, data, path or name, ctx)
        import coderules
        import unixcode
        if ext in ('ts', 'mts', 'cts', 'php', 'rb', 'pl'):                   # (the others: analyze_script)
            fetched_and_run(r, ext, [get_text(data, 8 * MB, True)])
        import srcfetch
        if ext in srcfetch.EXTS and ext != 'lua':
            started_from_source(r, ext, name, get_text(data, 8 * MB, True))
        texts = ext in coderules.MARKUP and unixcode.names_a_fetch(data[:4 * MB])
        base = name.replace('\\', '/').rpartition('/')[2].lower()
        if texts or ext in coderules.LANGUAGES or base in coderules.HAND_SHELLS or coderules.build_kind(name):
            have = {y[1] for y in r['reasons']}
            body = coderules.markup_texts(get_text(data, 4 * MB, True)).encode('utf-8', 'replace') if texts else data[:4 * MB]
            for pts, why in unixcode.handed(body, ABUSED_HOSTS, prose=coderules.build_kind(name) == 'told'):
                if why not in have:
                    add(r, pts, why)
    if kind in ('other', 'web'):
        import unixcode
        if unixcode.is_script(ext, data):
            unix_script(r, data, name, ctx)
    if kind in ('other', 'web', 'script'):
        behind_filler(r, data, name, ctx, depth, kind)
    # Windows runs a script by its extension whatever its first bytes are, so a script that starts like a PDF or an
    # archive is still read as a script.
    if ext in DRESSED_EXT and kind not in ('script', 'urlfile', 'web'):
        before = list(r['reasons'])
        add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
        if ext in WEB:
            analyze_web(r, data, name, ctx)
        else:
            carried_files(r, data, name, analyze_script(r, data, name, ctx), ctx, depth)
        if 'outside the signature' in r['details']:     # a signed program with room for a script in its signature block
            not_covered(r, before)
    # The same for a shortcut and for zip-based files (.zip, .jar, Office): Windows, Java and unzip tools go by the
    # name or by the end of the file, not by the first bytes.
    if ext == 'lnk' and kind != 'lnk':
        add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
        analyze_lnk(r, data, ctx)
    if ext in ZIP_EXT and kind in ARCHIVE_KINDS:
        if kind != 'zip' and zip_list_at_end(data):
            # (a tar whose last file is a zip ends like this too: no points for the disguise unless the zip ends the file)
            if zip_end_record(data, strict=True):
                add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
            if depth > MAX_NEST:
                bomb(r, f'archives nested more than {MAX_NEST} levels deep')
            else:
                src = open_shared(path) if path else io.BytesIO(bytes(data))
                with src:
                    analyze_zip(r, src, name, ctx, depth)
    elif ext in ZIP_EXT and kind != 'pe':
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
    # The first 32 KB of an .iso belong to nobody, so its mark counts whatever is written there. Some genuine images
    # that a PC can start from begin like a program.
    if kind != 'iso' and bytes(data[0x8001:0x8006]) in ISO_MARKS:
        if ext in ('iso', 'img') and kind != 'pe':
            add(r, 15, f'.{ext} file whose content is dressed up as another kind of file ({kind})')
        if depth > MAX_NEST:
            bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        else:
            analyze_iso(r, data, ctx, depth, truncated)
    elif ext in UNREADABLE_EXT and kind not in ('pe', '7z', 'rar', 'cab', 'disk', 'rawdisk', 'asar', 'wim') and not (
            ext in ('vhd', 'vhdx') and diskimage.is_image(data)):       # (that one was opened just above)
        # Unpackers look for their mark past a few bytes in front, as in a self-extracting program.
        subs, what = [], 'disk image' if ext in ('iso', 'vhd', 'vhdx', 'wim', 'esd', 'swm') else 'archive'
        unread = kind not in ARCHIVE_KINDS and (ext != 'tar' or bytes(data[:1 * MB]).strip(b'\0'))    # (only zeros: an empty tar)
        for k, rx in ARCHIVE_STARTS if ext in ('7z', 'rar', 'cab') and not truncated else ():
            m = rx.search(bytes(data[:8 * MB]))
            sub = m and len(data) - m.start() <= 1 * GB and _scan_carved(
                r, bytes(data[m.start():]), k, f'{k.upper()} archive after {m.start():,} other bytes', ctx, depth)
            subs += [sub] if sub else []
            unread = unread or m and not sub
        if subs:
            merge_members(r, subs)
        elif unread:
            _incomplete(r, f'the {what} could not be opened, so its contents were not checked')
    if ext == 'pdf' and kind not in ('pdf', 'pe') and b'%PDF-' in bytes(data[:PDF_START]):
        analyze_pdf(r, data, ctx, depth)
    if kind not in ('rtf', 'pe') and rtf_start(data[:64]):
        analyze_rtf(r, data, ctx, depth)
    # A mail program opens an .eml whatever is in its header lines or after its last part. (A web page saved as one
    # file, .mht, starts like a mail too, but a browser opens it.)
    if kind != 'eml' and (ext == 'eml' or kind not in ('web', 'script', 'urlfile') and mail_start(data)):
        if depth > MAX_NEST:
            bomb(r, f'archives nested more than {MAX_NEST} levels deep')
        else:
            before = r.get('members') or []
            analyze_eml(r, data, ctx, depth)
            r['members'] = sorted(before + (r.get('members') or []), key=lambda m: -m['score'])[:50]
            if truncated or size > MAIL_READ:
                incomplete(r, f'only the first {human(min(len(data), MAIL_READ))} of this e-mail was read')
    # These kinds are read up to a fixed size. Anything beyond it was not checked, and the result says so.
    cap = 32 * MB if ext in ('msi', 'msp', 'mst') and kind == 'ole' else READ_CAPS.get('script' if ext in DRESSED_EXT and ext not in WEB else kind)
    if cap and (size > cap or (truncated and kind != 'pe')) and not pdf_whole:
        looked = (kind in ('script', 'web', 'urlfile') or ext in DRESSED_EXT) and len(data) > cap and _read_far(r, name, data, cap, ctx, depth, kind)
        # (all of a text was looked at, but not with every rule: that says as little about it as the size of a program)
        incomplete(r, f'only the first {human(cap)} of this file was read' + (' completely' if looked else ''), LARGE if looked and not truncated else 8)
    elif kind == 'pe' and truncated:            # inside an archive: no look at the end of it, where a payload would be
        incomplete(r, f'only the first {human(len(data))} of this program was read', LARGE)
    # YARA named-rule detections (optional layer; hard points, so a valid signature
    # cannot hide them). No-op when yara-python is not installed.
    try:
        import webcode
        import yararules
        _ys = {}
        _ym = yararules.scan(_without_makers_commands(bytes(data)) if kind == 'script' and ext_of(name) in _SHOWS_COMMANDS else data, name, _ys)
        if _ys.get('error'):
            r['incomplete'] = True
            r['details']['named rules'] = _ys.get('why') or 'could not finish on this file'
        for _y in _ym:
            if _y.get('overlaps') and any(t == _y['overlaps'] for p, t, h in r['reasons']):
                r['details']['also matched'] = _y['rule']    # same finding as an Ellis check: not counted twice
                continue
            if any(t.startswith(IS_SCRIPT) for _, t, _ in r['reasons']):
                r['details']['also matched'] = _y['rule']    # (it was rated with these rules, too)
                continue
            if r.get('makers_own') and _y['rule'] == 'PowerShell_Download_And_Execute':
                continue                                     # (the rule cannot see whose address it is)
            if r.get('only_shown') and _y.get('overlaps') in webcode.SHELL_ACTS:
                continue                                     # (nor that a page only shows the command)
            if rules_file(ext_of(name), kind, data):
                continue                                     # (a list of what to look for holds just that, and nothing in Windows starts it)
            add(r, _y['points'], 'matches rule ' + _y['rule'] + ' (' + _y['desc'] + ')', hard=True)
    except Exception:
        pass


def rules_file(ext, kind, data):
    """Is this a text with search rules for YARA?"""
    return ext in ('yar', 'yara') and kind == 'other' and b'\0' not in bytes(data[:4096]) \
        and re.search(rb'(?m)^[ \t]{0,8}(?:(?:private|global)[ \t]{1,8}){0,2}rule[ \t]{1,8}\w{1,128}', data[:1 * MB]) is not None and b'condition:' in data


def scanner_failed(r, e):
    """The scanner itself stumbled over this file. That says nothing good about the file: 'crashed' tells Gatekeeper to
    ask instead of letting the program go."""
    r['error'], r['crashed'] = f'scanner error: {e.__class__.__name__}: {str(e)[:120]}', True
    incomplete(r, 'Ellis could not finish checking this file')


def _analyze_once(r, m, ctx, path, size, kind):
    """analyze_blob() for a file on disk. Python programs each bring the same thousands of files along. One with the very content
    and name of another in which this scan (ctx['same']) found nothing at all is not taken apart again. What depends on the
    place of a file is looked at after this, for each of them."""
    same, name = ctx.get('same'), os.path.basename(path)
    key = (r['sha256'], name) if same is not None and kind == 'script' and ext_of(name) in ('py', 'pyw') and r['sha256'] else None
    if key and key in same:
        r['kind'] = kind
        return
    before = dict(r, details=dict(r['details']), reasons=list(r['reasons']), members=list(r['members'])) if key else None
    analyze_blob(r, name, m, ctx, 0, path=path, size=size, kind=kind)
    if key and r == dict(before, kind=kind) and len(same) < 200000:
        same.add(key)


def analyze_file(path, ctx=None):
    """Static analysis of one file on disk (no signature/Defender/online yet)."""
    ctx = ctx or new_ctx()
    r = file_result(path)
    inside = getattr(_inside, 'n', 0)
    try:
        st = os.stat(path)
    except OSError as e:
        r['error'] = f'cannot open ({e.strerror})'
        r['gone'] = _is_gone(path, e)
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
                m = file_content(f)
                try:
                    kind = sniff(m, path)
                    if kind != 'other' or ext_of(path) in INTERESTING_EXT or size <= 256 * MB:
                        hc = cache_get(path, st, 'h')
                        if hc and len(hc) == 3:
                            r['sha256'], r['sha1'], r['md5'] = hc
                        else:
                            k0 = _cache_key(st, path)           # before reading: see cache_put
                            hash_all(r, m, f, ctx.get('cancel'))
                            cache_put(path, st, 'h', [r['sha256'], r['sha1'], r['md5']], k0)
                        ctx['hashes'] = r['sha256'], r['sha1'], r['md5']        # see scan_files: kept if the check fails
                    ctx['downloaded'] = (zone_info(path) or {}).get('ZoneId', '') in ('3', '4')        # see packed_signature
                    if own_text(path, m, r['sha256']):
                        r['kind'] = kind
                        r['details']['part of Ellis'] = ('unchanged since its release; the rules that read text were not '
                                                         'used on it, because it contains them')
                    else:
                        try:
                            _analyze_once(r, m, ctx, path, size, kind)
                        finally:
                            _let_go()
                        known = known_file(m, size)
                        if known:
                            r['details']['known file'] = known
                finally:
                    if not isinstance(m, bytes):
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
    code = r.get('unread_code')
    if code and (r.get('downloaded') or ext_of(code) == 'a3x') and 'not checked' not in r['details']:
        _incomplete(r, f'"{code}" is compiled code, which Ellis cannot read')
    if not r['error']:
        stream_checks(r, path, ctx)
    ioc_checks(r, path)
    if getattr(_inside, 'n', 0) != inside:
        r['inside'] = True
    _let_go()                       # (the checks of the code beside a program and of hidden streams came after the first one)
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
        if c and len(c) == 6 and now - c[3] < SIG_CACHE_DAYS * 86400 and (c[0] != 'NotTrusted' or c[5] == 2):
            # (5 values: from before 'o' told unchecked ones apart; not trusted, 1: from before the catalog was asked as well)
            res[p] = (c[0], c[1], c[2], c[4])
        else:
            todo.append((p, st))
    if not IS_WINDOWS:
        return res                                  # no verdict at all, rather than a false "untrusted certificate"
    if WT is not None:
        def one(x):
            p, st = x
            k0 = _cache_key(st, p)
            v = WT.verify(p)
            try:
                if _cache_key(os.stat(p), p) != k0:
                    return                          # not the file that was there a moment ago: no verdict, no cache
            except OSError:
                return
            res[p] = v
            if v[0] != 'UnknownError':
                cache_put(p, st, 's', [v[0], v[1], v[2], now, v[3], 2 if v[0] == 'NotTrusted' else 1], k0)
        if len(todo) < 8:
            for x in todo:
                one(x)
        else:                                       # (Windows reads each file whole for this)
            with ThreadPoolExecutor(6) as pool:
                list(pool.map(one, todo))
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
_TEST_BROWSER = 'google chrome for testing'
# what its setup program does, as every installer of a browser
_TEST_NORMAL = ENGINE_NORMAL | {'can change its own privileges (debug / token tricks)'}


# Aegis's score of 92% of harmless programs lies below this, and that of 0.07% of ordinary malware and 11% of the kind that
# is made to slip past antivirus programs (measured on the test weeks and the challenge set of EMBER2024).
LOOKS_CLEAN = 0.01
JVM_MIN = 5 * MB                        # Java's engine, server\\jvm.dll, has 10 MB and more
INJECTS = 'can write code into other running programs (process injection)'
_JAVA_NORMAL = {'can change its own privileges (debug / token tricks)', FUTURE_BUILD}


def open_build(r):
    """Does this unsigned program say it is one of the few that a well-known maker really gives out unsigned? Minecraft brings
    Microsoft's build of Java along, and Playwright, Puppeteer and Selenium bring Google's browser for tests. That is only
    what it says, so it just isn't held against it; every other check counts as always. For the browser the engine has
    to lie beside it."""
    comp, prod = (r.get('company') or '').lower(), str(r['details'].get('product') or '').lower()
    if comp == 'microsoft' and re.fullmatch(r'openjdk platform \d[\d.]{0,20}', prod):
        try:
            engine = '!' not in r['path'] and os.path.getsize(os.path.join(os.path.dirname(r['path']), 'server', 'jvm.dll')) >= JVM_MIN
        except OSError:
            engine = False
        if engine and r.get('looks', 1) < 0.1:
            # attach.dll is how Java's own tools look into a running Java program.
            r['reasons'] = [x for x in r['reasons'] if x[1] not in _JAVA_NORMAL and not (r['name'].lower() == 'attach.dll' and x[1] == INJECTS)]
        return True
    if comp == 'google inc.' and prod == 'firebase' and str(r['details'].get('program') or '').endswith('DLL (.NET)'):
        # Google's Firebase for games made with Unity: only the part in .NET, a small library that looks like no malware at all
        return (r.get('original_name') or '').lower() == (r.get('name') or '').lower() and r['name'].lower().startswith('firebase.') and r.get('looks', 1) < LOOKS_CLEAN
    if comp != 'google llc' or not prod.startswith(_TEST_BROWSER) or '!' in r['path']:
        return False
    try:
        if os.path.getsize(os.path.join(os.path.dirname(r['path']), 'chrome.dll')) < CHROMIUM_MIN:
            return False
    except OSError:
        return False
    r['reasons'] = [x for x in r['reasons'] if not x[1].startswith(BROWSER_IMPOSTER) and x[1] not in _TEST_NORMAL]
    return True


# Criminals buy certificates, or get one of Microsoft's that is good for three days, and use them until they are withdrawn,
# mostly within days. Honest makers renew theirs as well, so a new one is no reason for anything: it only speaks less for a
# program (points taken off, and what the heuristic reasons count for), and only for one that came from the internet, which is
# when somebody decides whether to start it. A program that was installed or updated on this PC is left as it was. Nothing
# remembered is asked, so the same file with the same mark is rated the same, whatever was checked before it.
NEW_SIGNER = (8, 0.8)


# How OpenAI and Anthropic name themselves as the maker of a program. Only the whole name: other makers' programs for ChatGPT or
# Claude have those words in their own names, and may.
AI_MAKERS = frozenset(('openai', 'openai opco llc', 'openai llc', 'openai l l c', 'openai inc', 'anthropic', 'anthropic pbc', 'anthropic inc'))


def ai_maker_name(x):
    return ' '.join(str(x or '').lower().replace(',', ' ').replace('.', ' ').split())


def names_ai_maker(r):
    """Does this program say that OpenAI or Anthropic made it? Not asked of .NET libraries, nor where the product has the same name:
    the .NET tools fill in the project's own name as the maker when none is given."""
    what, comp = str(r['details'].get('program') or ''), ai_maker_name(r.get('company'))
    return comp in AI_MAKERS and not ('.NET' in what and ('DLL' in what or comp == ai_maker_name(r['details'].get('product'))))


WINDOWS_SIGNERS = {'Microsoft Windows', 'Microsoft Windows Publisher', 'Microsoft Corporation'}


def apply_signature(r, st, cn, typ='', flags=None):
    """flags: see wintrust.py ('r' revocation checked, 'o' accepted though it could not be, 'm' chain ends in a
    Microsoft root, 'n' new certificate); None = not known, which
    is treated as checked (the PowerShell fallback, which has no way to tell)."""
    r['sig_status'], r['signer'] = st, cn
    prog = r['kind'] in ('pe', 'ole')
    kept = re.match(r'[a-z]:\\windows\\(?:microsoft\.net\\)?assembly\\(nativeimages_)?', plain(r['path']).lower())
    if st == 'NotSigned' and kept and kept[1] and r['name'].lower().endswith(('.ni.dll', '.ni.exe')):
        # Windows translates large .NET programs once and keeps the result there, where only an administrator can write. The
        # translated file has the texts of the program, but not its signature.
        r['reasons'] = [(p // 3, t + TRANSLATED, h) if p > 0 and not h and
                        t.startswith(('contains commands', 'contains hidden / encoded')) else (p, t, h) for p, t, h in r['reasons']]
    if st == 'Valid':
        r['signed_valid'] = True
        part = flags is not None and 'o' in flags
        revoc_ok = flags is None or 'r' in flags or part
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
        r['sig_discount'] = 'part' if trust and part else trust
        if trust and r['downloaded'] and flags and 'n' in flags and not r['trusted_signer'] and not ms_name:
            r['sig_discount'] = 'new'
            add(r, -NEW_SIGNER[0], f'digitally signed by {cn}, with a certificate issued in the last {WT.NEW_CERT if WT else 30} days')
        elif trust:
            add(r, -(22 if part else 25) if r['trusted_signer'] else -(12 if part else 15), f'digitally signed by {cn}')
        if part or not revoc_ok:
            # Valid as far as this PC can tell, but no revocation list for it is cached here, so a certificate
            # that was stolen and has since been withdrawn would look the same. When Windows itself accepts that
            # (nearly half of all signed programs), it lowers the score a little less; when it does not, nothing.
            # Only a little: with 8 points and 80%, a well-known hardware monitor became "Suspicious".
            r['details']['signed by'] += ' - could not check whether this certificate has been withdrawn'

    elif st == 'HashMismatch':
        add(r, 45, 'its digital signature is broken - the file was changed after it was signed', True)
    elif st in ('NotTrusted', 'UnknownError') and prog:
        # (many a maker of games signs with a certificate of its own, also the UnityPlayer.dll it passes on)
        add(r, 8 if not r['downloaded'] and r.get('looks', 1) < LOOKS_CLEAN else 15,
            'signed with a certificate Windows does not trust (self-made, expired or revoked)')
    elif st == 'NotSigned' and r['details'].get('known file'):
        return
    elif st == 'NotSigned' and prog:
        add(r, 5, 'not digitally signed')
        if r['downloaded']:
            add(r, 10, 'downloaded from the internet without a digital signature')
    comp = (r.get('company') or '').lower()
    if st == 'Valid' and not trusted_signer(cn) and ai_maker_name(cn) not in AI_MAKERS and not r.get('no_code') and names_ai_maker(r):
        add(r, 10, f'says it is made by "{r["company"]}" but is signed by {cn}')
    if comp and st != 'Valid' and not r.get('no_code'):
        # The short names only as a word of their own: "Intelligent Systems" and "Pineapple Studios" are other makers.
        if any(b in comp for b in ('microsoft', 'google', 'nvidia', 'mozilla', 'g.skill')) or \
                re.search(r'(?<![^\W\d_])(?:adobe|apple|intel|valve|discord)(?![^\W\d_])', comp) or names_ai_maker(r):
            if open_build(r) or r.get('cuda'):
                add(r, 4, f'is a build of {r["details"]["product"]}, which its maker gives out unsigned')
            elif r.get('filled_in'):
                add(r, 3, f'names "{r["company"]}" as its maker, which Visual Studio fills in by itself')
            elif kept or re.match(r'[a-z]:\\program files( \(x86\))?\\', plain(r['path']).lower()):
                # only an administrator can put a file there, and a few of every large maker's own files lack a signature
                add(r, 4 if kept and r.get('looks', 1) < LOOKS_CLEAN else 10, f'says it is made by "{r["company"]}" but has no valid signature')
            elif st == 'NotSigned' and not r['downloaded'] and r.get('looks', 1) < LOOKS_CLEAN:
                # Large makers do give out unsigned files: Chrome's and Electron's shader compiler, CUDA's libraries, protoc.
                add(r, 10, f'says it is made by "{r["company"]}" but has no valid signature')
            else:
                add(r, 25, f'claims to be made by "{r["company"]}" but has no valid signature')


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
SMALL_SCAN = 5                              # Defender is asked about every risky kind of file in a scan of this many
DEFENDER_FAILS = 3                          # so many failures in a row: it is switched off (another antivirus) or broken


def ask_defender(r, settings, total):
    """Is this a file that Defender is asked about as well?"""
    risky_kind = r['kind'] not in ('other', 'empty', 'cloud', '?')
    # A file named like a program whose content Ellis does not recognise as one has had none of the program
    # checks. It is rare in a folder of ordinary files, so Defender is asked about it without further reason.
    odd_program = r['kind'] == 'other' and ext_of(r['path']) in EXEC
    return bool(settings.get('defender', True) and not r['error'] and
                (odd_program or risky_kind and (r['score'] >= 20 or r['downloaded'] or (total or 99) <= SMALL_SCAN)))


def defender_said_clean(path, hours):
    """Did Defender find nothing in this file, as it is now, in the last so many hours?"""
    try:
        c = cache_get(path, os.stat(path), 'd')
    except OSError:
        return False
    return bool(c and len(c) == 2 and c[0] == 'clean' and time.time() - c[1] < hours * 3600)


def defender_scan_cached(path):
    """defender_scan, but a 'clean' answer for an unchanged file is reused for a day (Defender's definitions update
    about daily). Threats and errors are never cached, so anything flagged is checked again every time."""
    try:
        st = os.stat(path)
    except OSError:
        return defender_scan(path)
    if defender_said_clean(path, DEFENDER_CACHE_HOURS):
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
        # It writes UTF-8 whatever the system's language. A byte that cannot be read must not cost the whole answer.
        p = subprocess.run([exe, '-Scan', '-ScanType', '3', '-File', path, '-DisableRemediation'],
                           capture_output=True, encoding='utf-8', errors='replace', timeout=900, creationflags=NOWIN)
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
    """A look-up the user turned on gave no answer. The file is not remembered as clean, so the next scan asks again."""
    r['not_asked'] = True
    r.setdefault('details', {})[who] = ('not asked: its limit of requests is reached' if status == 429 else
                         'not asked: it does not accept the key in Settings' if status in (401, 403) else
                         f'no answer (error {status})' if status else 'could not be reached')


def _circl_doubt(j):
    """Why a CIRCL record does not vouch for its file, or ''. CIRCL also lists files that others reported as malware,
    and gives every record a trust value from 0 to 100, where 50 is neutral."""
    if j.get('KnownMalicious'):
        return 'also listed there as malicious'
    try:
        low = 'hashlookup:trust' in j and not float(j['hashlookup:trust']) >= 50
    except (TypeError, ValueError):
        low = False
    return 'with low trust' if low else ''


def online_checks(r, settings):
    """Sends only the file's hashes, never the file."""
    if not r['sha256']:
        return
    st, j = http_json(f'https://hashlookup.circl.lu/lookup/sha256/{r["sha256"]}')
    if st == 200 and j and isinstance(j, dict):
        src = j.get('ProductName') or j.get('FileName') or 'public software database'
        doubt = _circl_doubt(j)
        # "Known" is not "safe": the database also lists remote-control and password tools. It never offsets a
        # definite finding.
        if doubt:
            r['details']['CIRCL hashlookup'] = f'listed ({str(src)[:60]}), but {doubt}: this does not lower the risk'
        elif not any(h and p > 0 for p, t, h in r['reasons']):
            add(r, -15, f'known file (CIRCL hashlookup: {str(src)[:60]})')
        else:
            r['details']['CIRCL hashlookup'] = f'listed ({str(src)[:60]})'
    elif st == 0:                               # most often no connection, and then Team Cymru was not reached either
        _no_answer(r, 'CIRCL hashlookup', st)

    try:
        # The final dot makes this the full name. Without it, nslookup first asks for the name with this network's own
        # domain added, and so shows the fingerprint to that domain's servers. nslookup's own words are in the system's
        # language and old character set; only the plain digits of the answer are read.
        p = subprocess.run([V.sys_exe('nslookup.exe'), '-type=TXT', f'{r["md5"]}.malware.hash.cymru.com.'], capture_output=True,
                           encoding='ascii', errors='replace', timeout=10, creationflags=NOWIN)
        m = re.search(r'"(\d+) (\d+)"', p.stdout)
        if m and int(m.group(2)) >= 5:
            # This answer comes over ordinary DNS, which anyone on the network could fake. It still flags the file, but
            # on its own it never marks it as known malware, so it can't make Ellis quarantine anything by itself,
            # and its 60 points alone stop at High, never Critical.
            add(r, 60, f'reported as malware: {m.group(2)}% of antivirus engines detected it, according to Team Cymru', True)
    except Exception:                           # it took too long or could not start
        _no_answer(r, 'Team Cymru', 0)
    vt = (settings.get('vt_key') or '').strip()
    if vt and r['kind'] in ('pe', 'script', 'lnk', 'zip', 'ole', 'pdf', 'iso', '7z', 'rar', 'onenote', 'web', 'access'):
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
    return IS_WINDOWS and name in FULL_SKIP_DIRS and windows_owns(path)      # elsewhere no such folder is Windows' own


def starts_unasked(path, size):
    """Is this a file of a project folder that can start commands by itself, and does it have any? (openers.py)"""
    import openers
    if not openers.kind_of(path) or size > openers.MOST:
        return False
    try:
        with open_shared(path) as f:
            return openers.wanted(path, f.read(openers.MOST))
    except (OSError, ValueError):
        return False


def starts_like_program(path):
    """True when the file starts the way a Windows program or a shortcut does, also one that is written as text, or like a script
    under a harmless name. Reads 4 KB."""
    import carried
    import codetext
    try:
        with open_shared(path) as f:
            h = f.read(4 * KB)
    except (OSError, ValueError):
        return False
    return (h[:2] == b'MZ' or h[:20] == LNK_MAGIC or carried.begins(h)
            or ext_of(path) in codetext.ENDINGS and _is_text(h) and codetext.script_in(get_text(h, 4 * KB, True))[0] != '')


LNK_MAGIC = b'L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F'


def iter_files(root, max_depth=99, only_interesting=False, skip_dirs=None, unread=None, picked=False, tick=None):
    """The files under root. only_interesting=True keeps the file types that can carry an attack, judged by name.
    only_interesting=BY_CONTENT (a Full scan) also keeps any other file that starts like a program or a shortcut, so
    a program named "photo.jpg" is still checked, and it skips fewer folders. unread: a list that gets every folder
    that could not be opened, or not be listed to the end. picked: the user chose this folder, so nothing in it is left
    out but Windows' own folders. skip_dirs: names to leave out instead of the usual ones. tick(folder): called for every
    folder and every few files in it, also when none of them is kept (a drive full of photos); when it returns True, the
    listing ends."""
    import openers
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

    def missed(d):
        if unread is not None and unread[-1:] != [d]:       # once, also when every file in it fails
            unread.append(d)
    while stack:
        d, depth = stack.pop()
        if tick is not None and tick(d):
            return
        try:
            it = os.scandir(whole(d))
        except OSError:
            missed(d)
            continue
        with it:
            for n in itertools.count(1):
                try:
                    e = next(it, None)
                except OSError:             # a damaged folder, a stick pulled out: the scan goes on with the others
                    missed(d)
                    break
                if e is None:
                    break
                if tick is not None and n % 32 == 0 and tick(d):
                    return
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
                        if st.st_size >= 64 and starts_like_program(p) or stream_hides_program(p) or starts_unasked(p, st.st_size):
                            yield p
                    elif openers.kind_of(e.path):                # (a project folder on the Desktop or in Downloads)
                        st = e.stat(follow_symlinks=False)
                        if not _not_here(getattr(st, 'st_file_attributes', 0)) and starts_unasked(e.path, st.st_size):
                            yield whole(e.path)
                except FileNotFoundError:
                    pass                    # deleted a moment ago
                except OSError:             # listed, but may not be looked at (a Linux folder without the "x" right)
                    missed(d)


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


def signature_wanted(r):
    """Does a scan ask Windows about this file's signature? For a script other than .ps1 only when its reasons would get
    it reported: Windows signs its own scripts, and looking up every .js file of a project would take too long. Not when
    something is hidden in a stream of it: the signature does not cover that."""
    if r['kind'] == 'cloud':
        return False                            # asking would fetch the whole file
    return r['kind'] in ('pe', 'ole') or ext_of(r['path']) in ('ps1', 'msi', 'msix', 'appx') or \
        r['kind'] == 'script' and sum(p for p, t, h in r['reasons'] if p > 0) >= 20 and \
        not any('alternate data stream of this file' in t for p, t, h in r['reasons'] if p > 0)


def signature_counts(r, sig):
    """PowerShell files carry their signature inside, and one that no longer fits counts against them. For any other
    script only Windows' own lists of its files (catalogs) are used, because those cover every byte of the file."""
    return r['kind'] != 'script' or ext_of(r['path']) in ('ps1', 'psm1', 'psd1') or sig[0] == 'Valid' and sig[2] == 'Catalog'


def _not_finished(r, st, ctx):
    """The check of this file broke off. Its fingerprint was worked out before that: for the allow list, and to say
    so when it is a known malware sample."""
    try:
        hs = ctx.get('hashes') or st is not None and cache_get(r['path'], st, 'h')
        if hs and len(hs) == 3:
            r['sha256'], r['sha1'], r['md5'] = hs
        ioc_checks(r, r['path'])
    except Exception:
        pass                                # still short of memory, or the lists were what failed: the result says
                                            # "Could not fully scan" as it is, and the scan goes on


def look_at(p, settings, alike, cancel=None, st=None, known=None, key=None):
    """What is in one file, whatever happens on the way. alike: see _analyze_once. known, key: its fingerprints from an earlier
    scan, and what the file was like then (_cache_key); they count only while it still is."""
    ctx = new_ctx()
    ctx['cancel'] = cancel
    ctx['aegis'], ctx['same'] = bool(settings.get('aegis', True)), alike
    try:
        if known and key:
            cache_put(p, None, 'h', known, key)
        t, c = time.perf_counter(), time.thread_time()
        r = analyze_file(p, ctx)
        if r['incomplete'] and time.thread_time() - c > 0.7 * (time.perf_counter() - t):
            r['steady'] = True              # it had the processor nearly all of the time: it would come to the same again
        return r
    except (RecursionError, MemoryError) as e:
        r = file_result(p)                  # nested or expanded so far the scanner ran out: never "low risk"
        r['error'], r['crashed'] = f'scanner error: {e.__class__.__name__}', True
        bomb(r, 'nests or expands so far that the scanner had to stop')
    except Exception as e:
        r = file_result(p)
        scanner_failed(r, e)
    _not_finished(r, st, ctx)
    return r


def _for_others(settings):
    """What another process has to know to come to the same results (hands.py)."""
    import aegis
    return {'settings': {'aegis': bool(settings.get('aegis', True))}, 'iocs': {k: sorted(v) for k, v in IOCS.items()},
            'model': aegis.active_sha256(), 'sealed': seal.ENABLED}


def looks_for_another(told):
    """Called once in a process that only reads files for a scan: the same lists, model and rules as there. What it remembers
    stays in its own memory. A model that is not the same one ends it, and that scan does without it."""
    import aegis
    import yararules
    seal.ENABLED = bool(told['sealed'])
    import remembered
    _fc['data'] = remembered.Brief()
    for k, v in told['iocs'].items():
        IOCS[k] = set(v)
    intel_reload()
    if aegis.active_sha256() != told['model']:
        aegis.use_downloaded(os.path.join(APP_DIR, 'models'))
        if aegis.active_sha256() != told['model']:
            raise ValueError('another model')
    yararules.refresh()


LOOK_UP = 256                               # files whose remembered result is looked up together


def _remembered(files, gen, lists, cancel, pool):
    """(path, its remembered result or None, its stat) for each file. Most of the time of a repeated scan is waiting for Windows
    to open each file for its change number, so many are asked at once. In order."""
    def one(p):
        try:
            return p, *clean_result_cached(p, gen, lists)
        except Exception:
            return p, None, None
    files = iter(files)
    while not (cancel and cancel.is_set()):
        some = list(itertools.islice(files, LOOK_UP))
        if not some:
            return
        yield from pool.map(one, some, chunksize=16)


def _look_with_hands(files, settings, gen, lists, cancel, team, stats, keys, alike, most):
    """The results of many files, in the order in which they are ready. Read by several processes."""
    lost = object()

    def answer(p, d):
        st, key = stats.get(p), keys.get(p)
        r = d and d['r']
        if d is None:                       # the process ended over this file: as when the scanner itself fails
            r = file_result(p, st.st_size if st else 0)
            scanner_failed(r, RuntimeError('the file made the scanner stop'))
            _not_finished(r, st, {})
        elif r is None:                     # it could not be read there
            r = look_at(p, settings, alike, cancel, st)
        else:
            r['reasons'] = [tuple(x) for x in r['reasons']]
            if key and r['sha256'] and r['md5']:
                cache_put(p, st, 'h', [r['sha256'], r['sha1'], r['md5']], key)
        return r
    with ThreadPoolExecutor(8) as pool:
        todo = _remembered(files, gen, lists, cancel, pool)
        nxt = None
        while not (cancel and cancel.is_set()):
            while nxt is not lost and team.usable() and team.room(most()):
                nxt = next(todo, lost)
                if nxt is lost:
                    break
                p, r, st = nxt
                if r is not None:
                    yield p, r
                    if cancel and cancel.is_set():
                        return
                    continue
                stats[p] = st
                keys[p] = key = _cache_key(st, p) if st is not None else None
                if st is None:              # gone, or not to be opened: says so itself
                    yield p, look_at(p, settings, alike, cancel)
                    continue
                team.give(p, st.st_size, cache_get(p, st, 'h'), key, most())
            if not team.usable():           # none left: this process goes on alone
                while nxt is not lost and not (cancel and cancel.is_set()):
                    nxt = next(todo, lost)
                    if nxt is not lost:
                        p, r, st = nxt
                        stats[p], keys[p] = st, _cache_key(st, p) if st is not None else None
                        yield p, r or look_at(p, settings, alike, cancel, st)
            if nxt is lost and not team.waiting():
                for p, d in team.take(0):
                    yield p, answer(p, d)
                return
            for p, d in team.take():
                yield p, answer(p, d)


def scan_files(files, settings, progress=None, cancel=None, total=None, batch=40, hands=None, hands_now=None):
    """Yields finished results. `files` is any iterable of paths. hands: how many processes may read at the same time (None or 1:
    only this one, and the results come in the order of the files; with more they come as they are ready). hands_now(): how many
    of them may work at the moment."""
    batch_items = []
    done = 0
    gen, lists = reuse_gen(settings), lists_gen()
    stats, keys, tool, fails, alike = {}, {}, [], [0], set()

    def still_to_ask(r):
        """A remembered result says what Ellis itself found. Was Defender asked as well, as this scan would? In a small
        scan its answer counts for a day. In a large one any answer of the last seven days will do, because every
        question starts a program; but a file it never answered for is asked about again."""
        if not ask_defender(r, settings, total) or \
                defender_said_clean(r['path'], DEFENDER_CACHE_HOURS if (total or 99) <= SMALL_SCAN else 7 * 24):
            return False
        if fails[0] >= DEFENDER_FAILS:          # not one more useless question for each of thousands of files
            r['details']['Microsoft Defender'] = 'not asked: it did not answer for other files in this scan'
            return False
        if not tool:
            tool.append(find_mpcmdrun())
        return bool(tool[0])                    # a PC without Defender's tool: nobody to ask

    def stopped(r):
        """True after Stop. Each question can take minutes, so none is started any more, and the result says so. No
        points for it, unlike incomplete(): pressing Stop must not make a file look worse."""
        if not (cancel and cancel.is_set()):
            return False
        r['incomplete'] = True                  # so it does not read "No threats found" and is not remembered
        r['details']['scan stopped'] = 'before Microsoft Defender or an online service was asked about this file'
        return True

    def defender_step(r):
        if not defender_said_clean(r['path'], DEFENDER_CACHE_HOURS) and stopped(r):
            return
        status, names = defender_scan_cached(r['path'])
        fails[0] = fails[0] + 1 if status == 'error' else 0
        r['details']['Microsoft Defender'] = {'threat': 'DETECTED ' + ', '.join(names), 'clean': 'nothing found',
                                              'error': 'could not run (' + (names[0] if names else '') + ')'}[status]
        if status == 'threat':
            r['known_malware'] = True
            add(r, 90, 'Microsoft Defender identifies it as ' + ', '.join(names), True)

    def unchanged(path, key):
        try:
            return _cache_key(os.stat(path), path) == key
        except OSError:
            return False

    def only_touched(r, key):
        """Windows raises a file's change number when a program is started for the first time, though nothing in the file
        changes (it notes the signature it saw beside it). So when nothing but that number moved, the file is read once
        more, from the start. The new key, when that gives the same content for the same reasons, or None: then it counts
        as changed, and what the first reading found stays."""
        p = r['path']
        try:
            now = _cache_key(os.stat(p), p)
            if now[:4] != key[:4] or not r['sha256'] or r.get('incomplete') or cancel and cancel.is_set():
                return None
            ctx = new_ctx()
            ctx['cancel'], ctx['aegis'] = cancel, bool(settings.get('aegis', True))
            x = analyze_file(p, ctx)
        except Exception:
            return None
        same = not x['error'] and x['sha256'] == r['sha256'] and sorted(x['reasons']) == sorted(r['reasons'])
        return now if same and not x.get('incomplete') else None

    def reused(r):
        if r['known_malware']:                  # (else the score stays: not all of its reasons were remembered)
            finalize(r)
        elif r['incomplete'] and 'scan stopped' in r['details']:
            r['verdict'] = 'Could not fully scan'
        apply_allow(r)

    def finish(r, k0, sig):
        finalize(r)
        if settings.get('online') and r['kind'] not in ('other', 'empty', 'cloud', '?') and r['sha256'] and not stopped(r):
            online_checks(r, settings)
        finalize(r)
        apply_allow(r)
        remember_clean(r, stats.pop(r['path'], None), gen, k0, stopped=bool(cancel and cancel.is_set()), sig=sig, lists=lists)

    def flush(items):
        """The results that are ready. With an asker, one that waits for Defender comes later (arrived)."""
        ready = []

        def ask(r, then, *more):
            if asker is None:
                defender_step(r)
                then(r, *more)
                ready.append(r)
            else:
                later.append((asker.submit(defender_step, r), r, then, more))
        # the signature of an unchanged file is looked at again every week: a certificate can be withdrawn
        sig_paths = [r['path'] for r in items if (r.get('_sig') if r.get('_cached') else signature_wanted(r))]
        sigs = check_signatures(sig_paths) if sig_paths else {}
        for r in items:
            was, now = r.pop('_sig', None), sigs.get(r['path'])
            if r.pop('_cached', False):
                r['_again'] = True              # (for those who count: it was not read this time)
                if not (was and now and list(now[:2]) != was):
                    if still_to_ask(r):
                        ask(r, reused)
                    else:
                        reused(r)
                        ready.append(r)
                    continue
                p = r['path']                   # not what it was: the whole file is looked at again
                try:
                    stats[p] = os.stat(p)
                    keys[p] = _cache_key(stats[p], p)
                except OSError:
                    pass
                r = look_at(p, settings, alike, cancel, stats.get(p))
            # The content was read a moment ago and the signature is checked by path afterwards. Both must be about
            # the same, unchanged file: otherwise a harmful file could be read, then replaced with a signed one before
            # the signature check, and the two answers merged. The key was taken before the file was read.
            k0 = keys.pop(r['path'], None)
            same = k0 is None or bool(r['error']) or r['kind'] == 'cloud' or unchanged(r['path'], k0)
            if not same:
                k1 = only_touched(r, k0)
                if k1:                          # asked again: the first answer may be about something else
                    if r['path'] in sigs:
                        sigs.update(check_signatures([r['path']]))
                    same = unchanged(r['path'], k1)
                    k0 = k1 if same else k0
            if not same:
                incomplete(r, 'this file changed while it was being checked - scan it again')
            elif r['path'] in sigs and signature_counts(r, sigs[r['path']]):
                apply_signature(r, *sigs[r['path']])
            if settings.get('prevalence'):
                spectre_check(r)
            finalize(r)
            if ask_defender(r, settings, total):
                ask(r, finish, k0, sigs.get(r['path']))
            else:
                finish(r, k0, sigs.get(r['path']))
                ready.append(r)
        return ready

    def arrived(all_=False):
        """Those Defender has answered for in the meantime; at the end all_ of them, which after Stop are not waited for."""
        rest = []
        for x in later:
            f, r, then, more = x
            if not f.done():
                if not all_:
                    rest.append(x)
                    continue
                while not f.done() and not (cancel and cancel.is_set()):
                    wait([f], 0.2)
                if not f.done():                # (a copy: the answer may still come)
                    r = dict(r, details=dict(r['details']), reasons=list(r['reasons']))
                    stopped(r)
            then(r, *more)
            yield r
        later[:] = rest

    def one_by_one():
        for p in files:
            if cancel and cancel.is_set():
                return
            st = None
            try:
                r, st = clean_result_cached(p, gen, lists)
                if r is None:
                    stats[p] = st
                    keys[p] = _cache_key(st, p) if st is not None else None
            except Exception:
                r = None                        # (what is remembered could not be used: the file is read)
            yield p, r if r is not None else look_at(p, settings, alike, cancel, st)

    def together():
        team = _hands.Hands(hands, _for_others(settings))
        try:
            yield from _look_with_hands(files, settings, gen, lists, cancel, team, stats, keys, alike, hands_now or (lambda: None))
        finally:
            team.end()                          # also after Stop, and when nobody wants the rest

    many = bool(hands and hands > 1)
    if many:
        import hands as _hands
    # Defender is asked about one file while others are still being read: one of a few hundred megabytes takes it a while.
    asker, later = ThreadPoolExecutor(3, 'ask-defender') if many else None, []
    saved = time.monotonic()
    try:
        for p, r in together() if many else one_by_one():
            batch_items.append(r)
            done += 1
            if progress:
                progress(done, total, p)
            if len(batch_items) >= batch:
                yield from flush(batch_items)
                batch_items = []
                if later:
                    yield from arrived()
                if time.monotonic() - saved > 60:   # (by the clock: written after every 2,000 files it took longer than checking them)
                    cache_save()
                    saved = time.monotonic()
        if batch_items:
            yield from flush(batch_items)
        yield from arrived(True)
    finally:
        if asker:
            asker.shutdown(wait=False, cancel_futures=True)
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


# Letters of other alphabets that look like plain Latin ones: Cyrillic, Greek, Armenian.
LATIN_TWINS = set('асԁеһіјӏорԛѕԝхуҽпгѵѡԍ' 'αικνρτυωηοϲϳ' 'օոսհցգզքյ')
_LATIN_BASE = str.maketrans({'ı': 'i', 'ł': 'l', 'ø': 'o', 'đ': 'd', 'ð': 'd', 'ħ': 'h', 'ŧ': 't', 'ŋ': 'n', 'ĸ': 'k', 'ß': 'ss', 'æ': 'ae', 'œ': 'oe'})
_EAST_ASIAN = {'CJK', 'IDEOGRAPHIC', 'HIRAGANA', 'KATAKANA', 'HANGUL', 'BOPOMOFO'}
_OTHER_SCRIPTS = {'CYRILLIC', 'GREEK', 'ARMENIAN', 'ARABIC', 'HEBREW', 'THAI', 'LAO', 'KHMER', 'MYANMAR', 'DEVANAGARI', 'BENGALI',
                  'TAMIL', 'TELUGU', 'KANNADA', 'MALAYALAM', 'GUJARATI', 'GURMUKHI', 'SINHALA', 'GEORGIAN', 'ETHIOPIC'}


def _passes_for_another(label, own_ending, vietnam=False):
    """Can this part of an address (with letters outside plain ASCII) pass for another name? Names in one alphabet, and
    ordinary accented ones (münchen), are what such letters are there for. A mix of alphabets, a word made only of letters
    that look like Latin ones, or a known brand with accents is a trick. own_ending: the address ends in letters of
    another alphabet too, as in Russian or Greek national addresses. vietnam: it ends in .vn, where letters with two marks or
    a dot below are everyday spelling."""
    label = label.replace('l·l', 'll')              # Catalan
    scripts = set()
    for c in label:
        if c.isascii():
            scripts.update({'LATIN'} if c.isalpha() else ())
        elif unicodedata.category(c)[0] in 'LN':
            name = unicodedata.name(c, '?').replace('EXTENDED ARABIC', 'ARABIC')
            scripts.add(re.split('[ -]', name)[0])
        elif unicodedata.category(c)[0] != 'M' and c != '・':
            return True                             # a sign that can pass for a dot, a slash or a hyphen
    if scripts & _EAST_ASIAN:
        return bool(scripts - _EAST_ASIAN - {'LATIN'})
    if '・' in label:
        return True
    if scripts == {'LATIN'}:
        if any(not (c < '\u0180' or c in 'șț' or vietnam and (c in 'ơư' or '\u1ea0' <= c <= '\u1ef9'))
               for c in unicodedata.normalize('NFC', label)):
            return True                             # dots below, phonetic letters and the like
        parts = [''.join(c for c in unicodedata.normalize('NFKD', p) if not unicodedata.combining(c)).translate(_LATIN_BASE)
                 for p in label.split('-') if not p.isascii()]
        flat = [p.replace('l', 'i') for p in parts]                     # a dotless i passes for both
        names = [b.replace('-', '').replace('l', 'i') for b in BRANDS]
        return any(n == p or len(n) >= 6 and n in p for p in flat for n in names)
    if len(scripts) != 1 or not scripts <= _OTHER_SCRIPTS:
        return True
    return not own_ending and all(c in LATIN_TWINS or c.isascii() for c in label)


def foreign_letters(host):
    """(can it pass for another name, the name as it is shown) for a host name with xn-- parts, else None."""
    labels = host.split('.')
    if not any(x.startswith('xn--') for x in labels):
        return None
    shown, odd = [], False
    for x in labels:
        s = x
        try:
            if x.startswith('xn--') and len(x) <= 63:
                s = x[4:].encode('ascii').decode('punycode')
        except ValueError:                          # not a real one
            odd = True
        if not s.isprintable():                     # a hidden sign could turn round or break up the line it is shown in
            s, odd = x, True
        shown.append(s)
    own = not shown[-1].isascii()
    odd = odd or any(_passes_for_another(x, own, shown[-1] == 'vn') for x in shown[:-1] if not x.isascii()) or \
        any(x.startswith('xn--') and s.isascii() for x, s in zip(labels, shown))        # nothing foreign in it: made up
    return odd, '.'.join(shown)


def check_link(url):
    """Judges a web address without visiting it or sending it anywhere."""
    url = (url or '').strip().strip('<>"\'')
    if not url or len(url) > 4096:
        return {'ok': False, 'error': 'Paste a web address to check.'}
    hidden = re.match(r'(?i)(?>(?:https?:)?[\\/]*)[^\\/?#]+\\[\\/]*([^\\/?#]*)', url)
    if not re.match(r'(?i)^(?:[a-z][a-z0-9+.-]*://|https?:[\\/]{2})', url):
        url = 'http://' + url
    url = browser_address(url)
    try:
        parts = urllib.parse.urlsplit(url)
        host = site_name(parts.hostname or '')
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
    if hidden and ('@' in hidden.group(1) or re.match(r'\.[^.]+\.', hidden.group(1))):
        add(r, 30, f'hides the real address with a backslash (browsers open {host} and ignore the name after it)', True)
    foreign = foreign_letters(host)
    if foreign and foreign[0]:
        add(r, 25, f'uses look-alike letters from other alphabets ("{foreign[1]}")')
    elif foreign:
        add(r, 3, f'has letters that plain English does not use ("{foreign[1]}"): check that it is exactly the name you expect')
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
