# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis "Other" page: software updates (winget), device security, Wi-Fi check, temporary files, restore point
and Windows Settings shortcuts. See SPEC.md, "v1.1 additions".

app.Core owns one `Tools` object and app.Api exposes its public methods. Every child process runs hidden
(CREATE_NO_WINDOW) at below-normal priority, gets a timeout, takes its arguments as a list and never goes through
a shell. Slow work runs in a thread and reports back through the `emit(type, **fields)` callback (app.Core.emit).
"""
import os, re, json, stat, time, ctypes, shutil, datetime, tempfile, threading, subprocess, unicodedata
import elevate as V
import ransom

NOWIN = 0x08000000                  # CREATE_NO_WINDOW
BELOW_NORMAL = 0x00004000           # BELOW_NORMAL_PRIORITY_CLASS
CHILD_FLAGS = NOWIN | BELOW_NORMAL
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

WINGET_SCAN_TIMEOUT = 180
WINGET_INSTALL_TIMEOUT = 900
DEVICE_PS_TIMEOUT = 60
DEVICE_CACHE_SECONDS = 60
TEMP_MIN_AGE = 24 * 3600            # seconds: anything newer may belong to a program or installer that is running right now
TEMP_KEEP_DOCUMENTS = 30 * 86400    # a document opened from a ZIP or an e-mail is edited in this folder: it may be the only copy
# What counts as such a document. ransom.PERSONAL_EXTS lists only formats whose contents Ellis can check, so it lacks many.
# Endings that programs use for their own data (dat, bin, db, tmp) are left out: they are what a clean-up is for.
TEMP_KEEP_EXTS = ransom.PERSONAL_EXTS | set((
    'docm dot dotx dotm wbk asd xlsm xlsb xlt xltx xltm xla xlam pptm pot potx potm pps ppsx ppsm pub one onepkg vsd vsdx vsdm mpp '
    'accdb mdb dbf odt ott ods ots odp otp odg odb pages numbers key wps wpd hwp hwpx xps oxps epub mobi azw3 djvu tsv ipynb mht mhtml '
    'eml emlx msg pst mbox ics vcf kdbx '
    'tif tiff webp svg avif heif jfif jpe jp2 jxl dng cr2 cr3 crw nef nrw arw sr2 orf rw2 raf pef srw raw x3f xcf ai eps cdr indd kra '
    'afphoto afdesign afpub '
    'wav flac ogg oga opus wma aac aif aiff m4b amr mid midi avi mkv webm wmv mpg mpeg m4v 3gp mts m2ts flv vob '
    'dwg dxf dwt skp stl step stp 3dm 3mf blend f3d sldprt sldasm slddrw ipt iam').split())
TEMP_PROGRAM_EXTS = {'exe', 'dll', 'pyd', 'node', 'ocx'}     # held by Windows while a program runs them
RESTORE_TIMEOUT = 900

RESTORE_DESCRIPTION = 'Ellis restore point'
RESTORE_NOTE = ('Windows normally allows only one restore point every 24 hours. If one was made in the last 24 hours, '
                'Windows skips the new one; Ellis tells you when that happens.')

# open_settings(page): fixed allow-list. Nothing else is ever passed to the shell.
SETTINGS_PAGES = {
    'windowsupdate': 'ms-settings:windowsupdate',
    'deviceencryption': 'ms-settings:deviceencryption',
    'windowsdefender': 'ms-settings:windowsdefender',
    'network-wifi': 'ms-settings:network-wifi',
    'startupapps': 'ms-settings:startupapps',
    'storagesense': 'ms-settings:storagesense',
    'recovery': 'ms-settings:recovery',
    'remotedesktop': 'ms-settings:remotedesktop',
    'proxy': 'ms-settings:network-proxy',
    # pages of Windows Security; one that it does not know opens its first page
    'threat': 'windowsdefender://threat',
    'threatsettings': 'windowsdefender://threatsettings',
    'exclusions': 'windowsdefender://exclusions',
    'ransomware': 'windowsdefender://ransomwareprotection',
    'smartscreen': 'windowsdefender://smartscreenpua',
    'firewall': 'windowsdefender://network',
    'coreisolation': 'windowsdefender://coreisolation',
    'uac': os.path.join(os.environ.get('SystemRoot') or r'C:\Windows', 'System32', 'UserAccountControlSettings.exe'),
    'tpm': 'ms-settings:windowsdefender',       # Windows Security > Device security shows the TPM (tpm.msc needs admin)
}


def now_iso():
    return datetime.datetime.now().isoformat(timespec='seconds')


# ============================================================================= child processes
def run_hidden(args, timeout, env=None):
    """Runs args (a list, never a shell string) hidden at below-normal priority.
    Returns (returncode or None on timeout, stdout bytes, stderr bytes)."""
    if not isinstance(args, (list, tuple)) or not args:
        raise ValueError('args must be a non-empty list')
    p = subprocess.Popen(list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         creationflags=CHILD_FLAGS, env=env, shell=False)
    try:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out or b'', err or b''
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            out, err = p.communicate(timeout=10)
        except Exception:
            out, err = b'', b''
        return None, out or b'', err or b''


def run_ps(script, timeout):
    """Runs a PowerShell script hidden at below-normal priority, from memory (no .ps1 file in %TEMP% that another
    program could swap). Returns (rc, stdout text)."""
    rc, out, _ = V.run_ps_hidden(script, timeout=timeout, flags=CHILD_FLAGS)
    return rc, out.decode('utf-8', 'replace')


def json_from(text):
    i = text.find('{')
    if i < 0:
        return {}
    try:
        d = json.loads(text[i:text.rfind('}') + 1])
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def reg_value(root, path, name):
    import winreg
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def reg_key_exists(root, path):
    import winreg
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            return True
    except OSError:
        return False


# ============================================================================= winget output parsing
VT_RX = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]')
WINGET_ID_RX = re.compile(r'^[A-Za-z0-9][^\s"\'`&|<>^%;,]{0,199}$')
NO_UPGRADES_RX = re.compile(r'No installed package found|No applicable upgrade found|No available upgrade found|'
                            r'No newer package versions are available', re.I)
FOOTER_RX = re.compile(r'^\d+\s+(upgrades?|packages?|package\(s\))\b', re.I)
COUNT_RX = re.compile(r'^(\d+)\s+upgrades?\s+available', re.I | re.M)


def clean_output(raw):
    """bytes -> list of display lines: UTF-8 with replacement, VT sequences stripped, carriage-return progress
    redraws (spinners, progress bars) collapsed to what the terminal would finally show."""
    if isinstance(raw, bytes):
        raw = raw.decode('utf-8', 'replace')
    text = VT_RX.sub('', raw.replace('\ufeff', ''))
    out = []
    for line in text.split('\n'):
        line = line.rstrip('\r')
        if '\r' in line:
            line = line.rsplit('\r', 1)[1]
        while '\b' in line:                          # backspace redraws used by the spinner
            i = line.index('\b')
            line = line[:max(0, i - 1)] + line[i + 1:]
        line = ''.join(ch for ch in line if ch >= ' ' or ch == '\t').replace('\t', ' ')
        out.append(line.rstrip())
    return out


def _cw(ch):
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1


def split_columns(line, starts):
    """Splits a table line into fields at the given display-column starts (wide characters count as 2)."""
    cells = [''] * len(starts)
    col, idx = 0, 0
    for ch in line:
        while idx + 1 < len(starts) and col >= starts[idx + 1]:
            idx += 1
        cells[idx] += ch
        col += _cw(ch)
    return [c.strip() for c in cells]


def header_starts(header):
    starts, col, prev_space = [], 0, True
    for ch in header:
        if ch != ' ' and prev_space:
            starts.append(col)
        prev_space = ch == ' '
        col += _cw(ch)
    return starts


def parse_winget_table(raw):
    """Parses `winget upgrade` output. Returns (items, info) where info has 'no_upgrades', 'reported', 'tables',
    'message'. Every table in the output is read (winget prints a second one for packages that need explicit
    targeting). Rows are cut at the header's column positions."""
    lines = clean_output(raw)
    items, seen, tables = [], set(), 0
    info = {'no_upgrades': any(NO_UPGRADES_RX.search(l) for l in lines), 'reported': None, 'tables': 0, 'message': ''}
    m = COUNT_RX.search('\n'.join(l.strip() for l in lines))
    if m:
        info['reported'] = int(m.group(1))
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if i > 0 and len(line) >= 10 and set(line) == {'-'} and lines[i - 1].strip():
            starts = header_starts(lines[i - 1])
            if len(starts) >= 4:
                tables += 1
                j = i + 1
                while j < len(lines):
                    row = lines[j]
                    if not row.strip():
                        break
                    if FOOTER_RX.match(row.strip()) or (set(row.strip()) == {'-'}):
                        break
                    cells = split_columns(row, starts)
                    name, pid, cur, avail = cells[0], cells[1], cells[2], cells[3]
                    src = cells[4] if len(cells) > 4 else ''
                    if len(cells) > 5:                          # an unexpected extra header word: keep the last as source
                        src = cells[-1]
                    if name and pid and avail and not re.search(r'\s', pid):
                        if pid.lower() not in seen:
                            seen.add(pid.lower())
                            items.append({'name': name, 'id': pid, 'current': cur or 'Unknown', 'available': avail,
                                          'source': src})
                    j += 1
                i = j
                continue
        i += 1
    info['tables'] = tables
    tail = [l.strip() for l in lines if l.strip() and not set(l.strip()) <= set('-\\|/ ')]
    info['message'] = tail[-1] if tail else ''
    return items, info


def find_winget():
    """winget's own place first. shutil.which would also look in the current folder, where a downloaded
    winget.exe could be waiting."""
    la = os.environ.get('LOCALAPPDATA', '')
    p = os.path.join(la, 'Microsoft', 'WindowsApps', 'winget.exe') if la else ''
    if p and os.path.lexists(p):
        return p
    for d in os.environ.get('PATH', '').split(os.pathsep):      # absolute PATH folders only, never the current one
        if d and os.path.isabs(d) and os.path.isfile(os.path.join(d, 'winget.exe')):
            return os.path.join(d, 'winget.exe')
    return None


def winget_up_to_date(code):
    """Whether this answer of `winget upgrade` only means that there is nothing to update. Its words are in the language of
    Windows, its numbers are not."""
    return code is not None and code & 0xFFFFFFFF in (0x8A150014, 0x8A15002B)


def winget_error_text(code):
    if code is None:
        return 'timed out'
    known = {0x8A150014: 'No installed package found for this id.',
             0x8A15002B: 'No applicable upgrade found (it may already be up to date).',
             0x8A150101: 'The program is in use. Close it and try again.'}
    c = code & 0xFFFFFFFF
    return known.get(c, f'winget exit code 0x{c:08X}')


# ============================================================================= device security
# The newest Windows update among some entries of the update history. Titles are translated, KB numbers are not, so an
# entry needs a KB number, or a Windows version such as 25H2: that leaves out drivers and Store apps. These numbers don't
# count either, because they arrive all the time, also on a PC that gets no security updates: Defender definitions and
# platform, the malicious software removal tool, the Windows Security app and the parts of Windows Update itself.
WU_PICK_PS = r'''
function Get-GLastUpdate($entries) {
  $entries | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 -and "$($_.Title)" -match '\bKB\d{6,8}\b|\b\d\dH[12]\b' -and
    "$($_.Title)" -notmatch '\bKB(2267602|915597|2310138|4052623|890830|5007651|5001716|4023057)\b' } |
    Sort-Object Date -Descending | Select-Object -First 1
}
'''
DEVICE_PS = WU_PICK_PS + r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$o = [ordered]@{}
# InvariantCulture: otherwise the year, and the mark between hours and minutes, are those of the PC's region
function IsoUtc($d) { if ($d -is [datetime] -and $d.Year -gt 1970) { $d.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + 'Z' } else { $null } }
function IsoLocal($d) { if ($d -is [datetime] -and $d.Year -gt 1970) { IsoUtc $d.ToUniversalTime() } else { $null } }

# TPM. Get-Tpm and Win32_Tpm need admin: without it Get-Tpm says "not present" instead of failing, and Win32_Tpm
# takes seconds to say "access denied". So without admin go straight to the PnP device list (presence only).
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$o.admin = $admin
if ($admin) {
  try {
    $t = Get-Tpm
    $o.tpm = [ordered]@{ src = 'get-tpm'; present = [bool]$t.TpmPresent; ready = [bool]$t.TpmReady; enabled = [bool]$t.TpmEnabled; activated = [bool]$t.TpmActivated; ver = '' }
  } catch {
    $o.tpm_err = "$_"
    try {
      $w = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm
      if ($w) { $o.tpm = [ordered]@{ src = 'wmi'; present = $true; enabled = [bool]$w.IsEnabled_InitialValue; activated = [bool]$w.IsActivated_InitialValue; ver = [string]$w.SpecVersion } }
    } catch { $o.tpm_err2 = "$_" }
  }
}
if (-not $o.tpm) {
  try {
    $d = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass='SecurityDevices'" | Where-Object { $_.Service -eq 'TPM' -or $_.Name -match 'Trusted Platform Module' })
    if ($d.Count -gt 0) { $o.tpm = [ordered]@{ src = 'pnp'; present = $true; name = [string]$d[0].Name; status = [string]$d[0].Status } }
    else { $o.tpm = [ordered]@{ src = 'pnp'; present = $false } }
  } catch { $o.tpm_err3 = "$_" }
}

# BitLocker / Device Encryption on the system drive: Shell property (no admin) -> Win32_EncryptableVolume (admin)
$sd = $env:SystemDrive
try {
  $v = (New-Object -ComObject Shell.Application).NameSpace($sd).Self.ExtendedProperty('System.Volume.BitLockerProtection')
  if ($null -ne $v) { $o.bl = [ordered]@{ src = 'shell'; v = [int]$v } }
} catch { $o.bl_err = "$_" }
if (-not $o.bl) {
  try {
    $e = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$sd'"
    if ($e) { $o.bl = [ordered]@{ src = 'wmi'; prot = [int]$e.ProtectionStatus; conv = [int]$e.ConversionStatus } }
  } catch { $o.bl_err2 = "$_" }
}

# Windows Update: the history, newest first, in parts until one has a Windows update. Not LastInstallationSuccessDate:
# that date also moves without one.
try {
  $h = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $n = $h.GetTotalHistoryCount()
  for ($i = 0; $i -lt $n -and -not $o.wu_install; $i += 200) {
    $e = Get-GLastUpdate @($h.QueryHistory($i, [Math]::Min($n - $i, 200)))
    if ($e) { $o.wu_install = IsoUtc $e.Date; $o.wu_title = [string]$e.Title }
  }
} catch { $o.wu_err = "$_" }

# Defender signatures
try {
  $m = Get-MpComputerStatus
  $o.mp = [ordered]@{ updated = IsoLocal $m.AntivirusSignatureLastUpdated; age = [int64]$m.AntivirusSignatureAge; mode = [string]$m.AMRunningMode; ver = [string]$m.AntivirusSignatureVersion; av = [bool]$m.AntivirusEnabled }
} catch { $o.mp_err = "$_" }

# Other security products registered with Windows Security Center
try { $o.av3 = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { "$($_.displayName)=$('{0:X}' -f $_.productState)" }) } catch {}
try { $o.fw3 = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { "$($_.displayName)=$('{0:X}' -f $_.productState)" }) } catch {}

ConvertTo-Json -Compress -Depth 4 -InputObject $o
'''

BITLOCKER_SHELL = {  # System.Volume.BitLockerProtection
    0: ('unknown', 'This drive cannot be encrypted.'),
    1: ('ok', 'BitLocker is on.'),
    2: ('warn', 'BitLocker is off. Anyone who takes the drive out can read your files.'),
    3: ('ok', 'BitLocker is encrypting the drive now.'),
    4: ('warn', 'BitLocker is decrypting the drive (turning off).'),
    5: ('warn', 'BitLocker is suspended: the drive is encrypted but the key is not protected until it resumes.'),
    6: ('ok', 'BitLocker is on (drive locked).'),
    8: ('warn', 'Device encryption is waiting for activation: sign in with a Microsoft account or turn on BitLocker to protect the key.'),
}


def _parse_iso(s):
    """The time in s, or None. None also for a time that is still to come: it must not count as "today"."""
    if not s or not isinstance(s, str):
        return None
    try:
        dt = datetime.datetime.strptime(s.rstrip('Z'), '%Y-%m-%dT%H:%M:%S').replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    return dt if dt.year > 1970 and dt <= soon else None


def _age_days(dt):
    return max(0.0, (datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds() / 86400)


def _when_text(dt):
    loc = dt.astimezone()
    d = _age_days(dt)
    ago = 'today' if d < 1 else ('yesterday' if d < 2 else f'{int(d)} days ago')
    return f'{loc.day} {loc:%b %Y} ({ago})'


def _products(lst):
    """['Name=HEX', ...] from Security Center -> [(name, enabled)]."""
    out = []
    for a in lst or []:
        name, _, st = str(a).rpartition('=')
        try:
            on = ((int(st, 16) >> 12) & 0xF) == 1       # 0 off, 2 snoozed, 3 expired
        except ValueError:
            on = False
        out.append((name, on))
    return out


def device_items(d, secure_boot, reboot, firewall):
    """Builds the device_security() item list from the PowerShell JSON (d) and the registry facts."""
    items = []

    def add(key, label, state, detail, page):
        items.append({'key': key, 'label': label, 'state': state, 'detail': detail, 'page': page})

    # TPM
    t = d.get('tpm') if isinstance(d.get('tpm'), dict) else None
    hint = 'Open Windows Security > Device security to see it.'
    if not t:
        add('tpm', 'TPM security chip', 'unknown', 'Could not read the TPM state without admin rights. ' + hint, 'tpm')
    elif t.get('src') == 'get-tpm':
        if not t.get('present'):
            add('tpm', 'TPM security chip', 'bad', 'No TPM was found. It may be switched off in the BIOS/UEFI settings.', 'tpm')
        elif t.get('ready'):
            add('tpm', 'TPM security chip', 'ok', 'TPM present and ready.', 'tpm')
        else:
            add('tpm', 'TPM security chip', 'warn', 'A TPM is present but not ready for use.', 'tpm')
    elif t.get('src') == 'wmi':
        ver = str(t.get('ver') or '').split(',')[0].strip()
        vtxt = f' (version {ver})' if ver else ''
        if not t.get('present'):
            add('tpm', 'TPM security chip', 'bad', 'No TPM was found. It may be switched off in the BIOS/UEFI settings.', 'tpm')
        elif t.get('enabled') and t.get('activated'):
            add('tpm', 'TPM security chip', 'ok', f'TPM present, enabled and activated{vtxt}.', 'tpm')
        else:
            add('tpm', 'TPM security chip', 'warn', f'A TPM is present{vtxt} but not enabled and activated.', 'tpm')
    else:                                                   # pnp: presence only
        if t.get('present') and str(t.get('status', '')).upper() == 'OK':
            add('tpm', 'TPM security chip', 'ok', f'{t.get("name") or "TPM"} is present and Windows reports it working. '
                'Checking that it is fully ready needs admin rights.', 'tpm')
        else:
            add('tpm', 'TPM security chip', 'unknown', 'No working TPM was listed, but this check needs admin rights to be sure. '
                + hint, 'tpm')

    # Secure Boot
    if secure_boot == 1:
        add('secureboot', 'Secure Boot', 'ok', 'Secure Boot is on.', 'windowsdefender')
    elif secure_boot == 0:
        add('secureboot', 'Secure Boot', 'warn', 'Secure Boot is off. It can be turned on in the UEFI firmware settings.', 'windowsdefender')
    else:
        add('secureboot', 'Secure Boot', 'unknown', 'Secure Boot state not found: this PC may start in legacy BIOS mode.', 'windowsdefender')

    # BitLocker
    sd = os.environ.get('SystemDrive', 'C:')
    b = d.get('bl') if isinstance(d.get('bl'), dict) else None
    label = f'Drive encryption ({sd})'
    if not b:
        add('bitlocker', label, 'unknown', 'Could not read the BitLocker state without admin rights.', 'deviceencryption')
    elif b.get('src') == 'shell':
        st, txt = BITLOCKER_SHELL.get(int(b.get('v', -1)), ('unknown', f'BitLocker reported state {b.get("v")}.'))
        add('bitlocker', label, st, txt, 'deviceencryption')
    else:
        prot, conv = b.get('prot'), b.get('conv')
        if prot == 1:
            add('bitlocker', label, 'ok', 'BitLocker is on.', 'deviceencryption')
        elif conv in (1, 2):
            add('bitlocker', label, 'warn', 'The drive is encrypted but protection is suspended.', 'deviceencryption')
        elif prot == 0:
            add('bitlocker', label, 'warn', 'BitLocker is off. Anyone who takes the drive out can read your files.', 'deviceencryption')
        else:
            add('bitlocker', label, 'unknown', 'BitLocker state could not be read.', 'deviceencryption')

    # Windows Update
    dt = _parse_iso(d.get('wu_install'))
    parts, st = [], 'unknown'
    if dt:
        age = _age_days(dt)
        st = 'ok' if age <= 40 else ('warn' if age <= 90 else 'bad')
        parts.append(f'Last updates installed {_when_text(dt)}.')
        if age > 40:
            parts.append('Check for updates.')
    else:
        parts.append('The date of the last installed update could not be read.')
    if reboot:
        parts.append('A restart is pending to finish installing updates.')
        if st in ('ok', 'unknown'):
            st = 'warn'
    else:
        parts.append('No restart pending.')
    add('windowsupdate', 'Windows Update', st, ' '.join(parts), 'windowsupdate')

    # Firewall
    third = [n for n, on in _products(d.get('fw3')) if on and 'windows' not in n.lower()]
    names = {'domain': 'Domain', 'private': 'Private', 'public': 'Public'}
    off = [names[k] for k, v in firewall.items() if v is False]
    unk = [names[k] for k, v in firewall.items() if v is None]
    if not off and not unk:
        add('firewall', 'Firewall', 'ok', 'Windows Firewall is on for the Domain, Private and Public networks.', 'windowsdefender')
    elif off and third:
        add('firewall', 'Firewall', 'ok', f'{third[0]} is managing the firewall (Windows Firewall is off for: {", ".join(off)}).',
            'windowsdefender')
    elif off:
        add('firewall', 'Firewall', 'bad' if 'Public' in off or 'Private' in off else 'warn',
            f'Windows Firewall is off for: {", ".join(off)} network{"s" if len(off) > 1 else ""}.', 'windowsdefender')
    else:
        add('firewall', 'Firewall', 'unknown', 'The firewall state could not be read.', 'windowsdefender')

    # Defender signatures
    mp = d.get('mp') if isinstance(d.get('mp'), dict) else None
    other_av = [n for n, on in _products(d.get('av3')) if on and 'defender' not in n.lower()]
    if mp:
        up = _parse_iso(mp.get('updated'))
        age = _age_days(up) if up else (float(mp['age']) if isinstance(mp.get('age'), (int, float)) and 0 <= mp['age'] < 100000 else None)
        mode = str(mp.get('mode') or '')
        passive = 'passive' in mode.lower() or (mode and mode.lower() != 'normal')
        if mp.get('av') is False and not other_av:
            add('defender', 'Defender virus definitions', 'bad', 'Microsoft Defender is switched off, and Windows names no '
                'other antivirus that is on. Open Windows Security and switch virus protection on.', 'windowsdefender')
        elif age is None:
            add('defender', 'Defender virus definitions', 'unknown', 'The definitions date could not be read.', 'windowsdefender')
        else:
            when = _when_text(up) if up else f'{int(age)} days ago'
            st = 'ok' if age <= 2 else ('warn' if age <= 7 else 'bad')
            txt = f'Definitions updated {when}' + (f', version {mp["ver"]}' if mp.get('ver') else '') + '.'
            if passive and other_av:
                txt += f' Defender is in {mode or "passive"} mode; {other_av[0]} is the main antivirus.'
                st = 'ok' if st == 'ok' else 'unknown'
            elif age > 2:
                txt += ' Open Windows Security and check for protection updates.'
            add('defender', 'Defender virus definitions', st, txt, 'windowsdefender')
    elif other_av:
        add('defender', 'Defender virus definitions', 'unknown', f'Microsoft Defender is not running; {other_av[0]} is the antivirus.',
            'windowsdefender')
    else:
        add('defender', 'Defender virus definitions', 'unknown', 'Could not read the Defender status.', 'windowsdefender')
    return items


def read_firewall_registry():
    """{'domain'|'private'|'public': True/False/None}. A Group Policy value wins over the local setting."""
    import winreg
    out = {}
    base = r'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
    pol = r'SOFTWARE\Policies\Microsoft\WindowsFirewall'
    for key, local, policy in (('domain', 'DomainProfile', 'DomainProfile'), ('private', 'StandardProfile', 'PrivateProfile'),
                               ('public', 'PublicProfile', 'PublicProfile')):
        v = reg_value(winreg.HKEY_LOCAL_MACHINE, f'{pol}\\{policy}', 'EnableFirewall')
        if v is None:
            v = reg_value(winreg.HKEY_LOCAL_MACHINE, f'{base}\\{local}', 'EnableFirewall')
        out[key] = None if v is None else bool(v)
    return out


def read_reboot_pending():
    import winreg
    return (reg_key_exists(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
            or reg_key_exists(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))


def read_secure_boot():
    import winreg
    v = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled')
    return None if v is None else int(v)


# ============================================================================= Wi-Fi
WIFI_KV_RX = re.compile(r'^\s*([A-Za-z][A-Za-z0-9 ()/.-]*?)\s+:\s?(.*)$')


def decode_console(raw):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        try:
            return raw.decode(f'cp{ctypes.windll.kernel32.GetOEMCP()}', 'replace')
        except (LookupError, AttributeError, OSError):
            return raw.decode('latin-1', 'replace')


def parse_netsh_interfaces(text):
    """English `netsh wlan show interfaces` output -> list of {field: value} blocks (one per adapter)."""
    blocks, cur = [], None
    for line in text.splitlines():
        m = WIFI_KV_RX.match(line)
        if not m:
            continue
        k, v = m.group(1).strip().lower(), m.group(2).strip()
        if k == 'name':
            cur = {}
            blocks.append(cur)
        if cur is not None:
            if k not in cur:
                cur[k] = v
            elif cur[k] != v:
                cur.setdefault('repeated', set()).add(k)
    return blocks


def wifi_verdict(text):
    """netsh text -> the wifi_check() result."""
    low = text.lower()
    res = {'ok': True, 'connected': False, 'ssid': '', 'auth': '', 'cipher': '', 'state': '', 'detail': '', 'level': 'unknown',
           'adapter': ''}
    blocks = parse_netsh_interfaces(text)
    if not blocks and 'no wireless interface' in low:
        res.update(state='no_adapter', detail='This PC has no Wi-Fi adapter (or it is switched off in Device Manager).')
        return res
    if not blocks and 'wlansvc' in low and 'not running' in low:
        res.update(state='service_off', detail='The WLAN AutoConfig service is not running, so Wi-Fi is off.')
        return res
    if not blocks:
        if 'location' in low and 'permission' in low:
            res.update(state='needs_location', detail='Windows only shows Wi-Fi details to apps when Location services are on '
                       '(Settings > Privacy & security > Location).')
        else:
            res.update(state='unknown', detail='Could not read the Wi-Fi state (Windows may not be in English).')
        return res
    if not any(x.get('state') for x in blocks):         # German Windows says "Name" too, but "Status" instead of "State"
        res.update(state='unknown', detail='Could not read the Wi-Fi state (Windows may not be in English).')
        return res
    b = next((x for x in blocks if x.get('state', '').lower() == 'connected'), blocks[0])
    state = b.get('state', '').lower()
    res['adapter'] = b.get('description') or b.get('name', '')
    res['state'] = state or 'unknown'
    if state != 'connected':
        radio = b.get('radio status', '')
        extra = ' The Wi-Fi radio is off.' if 'off' in radio.lower() else ''
        res.update(detail=f'Wi-Fi is not connected ({state or "unknown state"}).{extra}', level='unknown')
        return res
    ssid, auth, cipher = b.get('ssid', ''), b.get('authentication', ''), b.get('cipher', '')
    res.update(connected=True, ssid=ssid, auth=auth, cipher=cipher)
    a, c = auth.lower(), cipher.lower()
    if not ssid and 'location' in low:
        res['detail'] = 'Connected, but Windows hides the network name until Location services are on. '
    if b.get('repeated', set()) & {'authentication', 'cipher', 'state'}:
        # Windows gives each of these once per adapter. A second, different one can only come from a network name with
        # line breaks in it, written to look like Windows' own answer: whoever set it up is hiding something.
        res.update(level='bad', detail='The name of this network is made to imitate Windows\' own answer about its security, so '
                   'Ellis cannot tell how it is protected. Disconnect from it unless you know who runs it.')
    elif a in ('open', 'none', '') and c in ('none', ''):
        res.update(level='bad', detail=res['detail'] + 'This network is open (no password): anyone nearby can see unencrypted '
                   'traffic. Avoid signing in to anything important, or use a trusted VPN.')
    elif a.startswith('open') or 'wep' in a or 'wep' in c:
        res.update(level='bad', detail=res['detail'] + f'This network uses outdated WEP security ({auth}/{cipher}), which can be '
                   'broken in minutes. Change the router to WPA2 or WPA3.')
    elif 'tkip' in c or re.fullmatch(r'wpa(-personal|-enterprise|-psk)?', a):
        res.update(level='warn', detail=res['detail'] + f'This network uses old WPA/TKIP security ({auth}, {cipher}). Change the '
                   'router to WPA2 (AES/CCMP) or WPA3.')
    else:
        res.update(level='ok', detail=res['detail'] + f'Connected to "{ssid}" with {auth} ({cipher}).')
    return res


# ============================================================================= temporary files
def _is_reparse(st):
    return bool(getattr(st, 'st_file_attributes', 0) & FILE_ATTRIBUTE_REPARSE_POINT) or stat.S_ISLNK(st.st_mode)


def _norm(p):
    return os.path.normcase(os.path.normpath(p))


def temp_root(path=None):
    """The resolved %TEMP% folder, or raises ValueError if it is somewhere that must never be cleaned."""
    raw = path if path is not None else os.environ.get('TEMP') or os.environ.get('TMP') or ''
    if not raw:
        raise ValueError('%TEMP% is not set.')
    root = os.path.realpath(os.path.abspath(raw))
    if not os.path.isdir(root):
        raise ValueError(f'The temporary folder does not exist: {root}')
    n = _norm(root)
    drive, rest = os.path.splitdrive(n)
    if not rest.strip('\\/') or n.startswith('\\\\') and len([x for x in n.split('\\') if x]) <= 2:
        raise ValueError(f'Refusing to clean {root}: it is a drive or share root.')
    windir = _norm(os.path.realpath(os.environ.get('SystemRoot') or os.environ.get('windir') or r'C:\Windows'))
    protected = [windir, _norm(r'C:\Windows')]
    for v in ('USERPROFILE', 'PUBLIC', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'APPDATA', 'LOCALAPPDATA',
              'OneDrive', 'SystemDrive'):
        if os.environ.get(v):
            protected.append(_norm(os.path.realpath(os.environ[v] + ('\\' if v == 'SystemDrive' else ''))))
    try:
        protected.append(_norm(os.path.realpath(os.path.expanduser('~'))))
    except Exception:
        pass
    for p in protected:
        if n == p or p.startswith(n.rstrip('\\') + '\\'):
            raise ValueError(f'Refusing to clean {root}: it is (or contains) {p}.')
    for w in {windir, _norm(r'C:\Windows')}:
        if n.startswith(w + '\\') and not (n == w + '\\temp' or n.startswith(w + '\\temp\\')):
            raise ValueError(f'Refusing to clean {root}: it is inside the Windows folder.')
    # %TEMP% is only an environment variable, and any program running as the user can change it. So the folder must
    # also not be somewhere that is never a temporary folder: inside Program Files or ProgramData, or inside the user
    # folder anywhere but AppData\Local (Documents, Desktop, OneDrive...).
    def under(base):
        return bool(base) and n.startswith(base.rstrip('\\') + '\\')
    for v in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData', 'PUBLIC'):
        if os.environ.get(v) and under(_norm(os.path.realpath(os.environ[v]))):
            raise ValueError(f'Refusing to clean {root}: it is inside {os.environ[v]}.')
    local = {_norm(os.path.realpath(x)) for x in (os.environ.get('LOCALAPPDATA'), _shell_local_appdata()) if x}
    home = _norm(os.path.realpath(os.path.expanduser('~')))
    if under(home) and not any(under(x) for x in local):
        raise ValueError(f'Refusing to clean {root}: it is inside your user folder but not a temporary folder.')
    # As administrator a wrong folder would cost far more, so only the standard one is accepted.
    if path is None and _is_elevated():
        std = _norm(os.path.realpath(os.path.join(_shell_local_appdata() or '', 'Temp')))
        if not _shell_local_appdata() or n != std:
            raise ValueError(f'Refusing to clean {root}: Ellis is running as administrator and this is not the '
                             'standard temporary folder.')
    return root


def _shell_local_appdata():
    """AppData\\Local as Windows itself reports it (not from the environment, which a program can change)."""
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x1C, None, 0, buf) == 0:      # CSIDL_LOCAL_APPDATA
            return buf.value
    except Exception:
        pass
    return ''


def _is_elevated():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _delete_checked(path, rootn, is_dir=False):
    """Deletes one file, or one empty folder, through an open handle, after asking Windows where that handle really
    is. Checking the path and then deleting by path leaves a moment in which the folder above it can be swapped for a
    link to somewhere else; a handle cannot be redirected. Raises PermissionError if it is a link or outside rootn."""
    import ctypes
    from ctypes import wintypes as W
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateFileW.restype = W.HANDLE
    k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    k.GetFinalPathNameByHandleW.argtypes = [W.HANDLE, W.LPWSTR, W.DWORD, W.DWORD]
    k.GetFileInformationByHandle.argtypes = [W.HANDLE, ctypes.c_void_p]
    k.SetFileInformationByHandle.argtypes = [W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.DWORD]
    k.CloseHandle.argtypes = [W.HANDLE]
    p = path if path.startswith('\\\\') or len(path) < 240 else '\\\\?\\' + path
    # DELETE | FILE_READ_ATTRIBUTES; share everything; OPEN_EXISTING; BACKUP_SEMANTICS | OPEN_REPARSE_POINT
    h = k.CreateFileW(p, 0x10000 | 0x80, 7, None, 3, 0x02000000 | 0x00200000, None)
    if h is None or h == W.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = (W.DWORD * 13)()                                   # BY_HANDLE_FILE_INFORMATION; [0] is the attributes
        if not k.GetFileInformationByHandle(h, info):
            raise ctypes.WinError(ctypes.get_last_error())
        if info[0] & FILE_ATTRIBUTE_REPARSE_POINT or bool(info[0] & 0x10) != bool(is_dir):
            raise PermissionError(13, 'changed while Ellis was looking at it', path)
        buf = ctypes.create_unicode_buffer(32768)
        if not k.GetFinalPathNameByHandleW(h, buf, 32768, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        real = buf.value
        real = '\\\\' + real[8:] if real.startswith('\\\\?\\UNC\\') else real[4:] if real.startswith('\\\\?\\') else real
        if not _norm(real).startswith(rootn):
            raise PermissionError(13, 'is no longer inside the temporary folder', path)
        flag = ctypes.c_ubyte(1)
        if not k.SetFileInformationByHandle(h, 4, ctypes.byref(flag), 1):       # FileDispositionInfo: delete on close
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        k.CloseHandle(h)


def _recent(st, cutoff):
    t = st.st_mtime
    bt = getattr(st, 'st_birthtime', None)
    if bt is None:
        bt = st.st_ctime                    # creation time on Windows before Python 3.12
    return max(t, bt) >= cutoff


def _program_running(folder, cancel=None):
    """Does a program or library somewhere in this folder run right now? Windows refuses write access to one that does,
    so this asks for write access and closes the file again; nothing is written. A read-only file refuses it as well,
    running or not, so that says nothing."""
    from ctypes import wintypes as W
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateFileW.restype = W.HANDLE
    k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    k.CloseHandle.argtypes = [W.HANDLE]
    stack = [folder]
    while stack:
        try:
            with os.scandir(stack.pop()) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            if cancel is not None and cancel.is_set():
                return True
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if _is_reparse(st):
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(e.path)
            elif ransom.ext_of(e.name) in TEMP_PROGRAM_EXTS:
                p = e.path if e.path.startswith('\\\\') or len(e.path) < 240 else '\\\\?\\' + e.path
                # FILE_WRITE_DATA; share everything; OPEN_EXISTING; OPEN_REPARSE_POINT
                h = k.CreateFileW(p, 0x2, 7, None, 3, 0x00200000, None)
                if h is not None and h != W.HANDLE(-1).value:
                    k.CloseHandle(h)
                elif ctypes.get_last_error() == 32:                     # ERROR_SHARING_VIOLATION
                    return True
    return False


def temp_measure(root):
    """(bytes, files) under root, never following links or reparse points."""
    total = files = 0
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if _is_reparse(st):
                    continue
                if stat.S_ISDIR(st.st_mode):
                    stack.append(e.path)
                else:
                    total += st.st_size
                    files += 1
    return total, files


def temp_delete(root, min_age=TEMP_MIN_AGE, cancel=None):
    """Deletes old files under root (the resolved TEMP folder), then the folders left empty. Never follows a link,
    never enters or removes a reparse point (junction, symlink, mount point), skips anything changed or created in
    the last min_age seconds, anything locked, and whole folders a program is running from. Documents, pictures and other
    personal files stay at least TEMP_KEEP_DOCUMENTS. Returns {'freed', 'deleted', 'skipped', 'folders'}."""
    root = os.path.realpath(root)
    rootn = _norm(root).rstrip('\\') + '\\'
    cutoff = time.time() - min_age
    keep = min(cutoff, time.time() - TEMP_KEEP_DOCUMENTS)
    res = {'freed': 0, 'deleted': 0, 'skipped': 0, 'folders': 0}

    def inside(p):
        return _norm(p).startswith(rootn)

    def walk(d, depth):
        """Returns True if d is now empty."""
        if depth > 64:
            res['skipped'] += 1
            return False
        try:
            it = os.scandir(d)
        except OSError:
            res['skipped'] += 1
            return False
        empty = True
        with it:
            entries = list(it)
        for e in entries:
            if cancel is not None and cancel.is_set():
                return False
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                res['skipped'] += 1
                empty = False
                continue
            if _is_reparse(st) or e.is_symlink() or (hasattr(e, 'is_junction') and e.is_junction()):
                res['skipped'] += 1                     # never enter, never delete: the link stays as it is
                empty = False
                continue
            if not inside(e.path):
                res['skipped'] += 1
                empty = False
                continue
            if stat.S_ISDIR(st.st_mode):
                if _recent(st, cutoff):
                    res['skipped'] += 1                 # a new folder: an installer may be unpacking into it
                    empty = False
                    continue
                if not _norm(os.path.realpath(e.path)).startswith(rootn):
                    res['skipped'] += 1                 # resolves outside TEMP after all: leave it
                    empty = False
                    continue
                if depth == 0 and _program_running(e.path, cancel):
                    res['skipped'] += 1                 # its other files are not locked, but the program needs them
                    empty = False
                    continue
                if walk(e.path, depth + 1):
                    try:
                        _delete_checked(e.path, rootn, is_dir=True)
                        res['folders'] += 1
                    except OSError:
                        empty = False
                else:
                    empty = False
                continue
            if _recent(st, keep if ransom.ext_of(e.name) in TEMP_KEEP_EXTS else cutoff):
                res['skipped'] += 1
                empty = False
                continue
            try:
                _delete_checked(e.path, rootn)
            except PermissionError:
                try:                                    # read-only file: clear the flag and try once more
                    if st.st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
                        os.chmod(e.path, stat.S_IWRITE | stat.S_IREAD)
                        _delete_checked(e.path, rootn)
                    else:
                        raise PermissionError
                except OSError:
                    res['skipped'] += 1                 # locked or in use
                    empty = False
                    continue
            except FileNotFoundError:
                continue
            except OSError:
                res['skipped'] += 1
                empty = False
                continue
            res['freed'] += st.st_size
            res['deleted'] += 1
        return empty

    walk(root, 0)                                       # root itself is never removed
    return res


# ============================================================================= restore point
# The two scripts below run as administrator, from memory (elevate.run_as_admin). They report back through their exit
# code only. An earlier version had them write a result file into Ellis's data folder; any program running as the user
# can turn that folder into a link, and the administrator's write would then have landed wherever the link pointed.
# An elevated script must never write to, or delete from, a place an ordinary program controls.
RESTORE_CODES = {0: ('created', 'Restore point created.'),
                 10: ('limited', ''),
                 11: ('failed', 'Windows did not create a restore point. System Protection may be off for the system drive.'),
                 12: ('failed', 'Windows reported an error while making the restore point. System Protection may be off '
                                'for the system drive (Control Panel > Recovery > Configure System Restore).')}
RESTORE_PS = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$code = 12
try {
  $before = Get-Date
  $w = $null
  Checkpoint-Computer -Description 'Ellis restore point' -RestorePointType MODIFY_SETTINGS -WarningVariable w -WarningAction SilentlyContinue
  $last = Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Sort-Object SequenceNumber | Select-Object -Last 1
  $made = $false
  if ($last) { $made = ($last.Description -eq 'Ellis restore point') -and ($last.ConvertToDateTime($last.CreationTime) -ge $before.AddMinutes(-2)) }
  if ($made) { $code = 0 } elseif ($w) { $code = 10 } else { $code = 11 }
} catch {
  $code = 12
}
Stop-G $code
'''


OFFLINE_PS = r'''
$ErrorActionPreference = 'Stop'
$code = 1
try {
  Start-MpWDOScan
  $code = 0
} catch {
  $code = 1
}
Stop-G $code
'''


# ---------------------------------------------------------------------- recommended add-ons
# A fixed list. Ellis only opens these official store and download pages in the default browser:
# it never installs anything itself, and the page can't ask it to open any other address.
PICK_EXTENSIONS = [
    {'key': 'ubol', 'name': 'uBlock Origin Lite',
     'what': 'Blocks ads, trackers and many malicious sites.',
     'ids': ('ddkjiahejlhfcafbddmgiahcphecmpfh', 'cimighlppcgcoapaliogpjjdehbnofhn'),
     'ff_names': ('ublock origin lite',),
     'stores': {'chrome': 'https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh',
                'edge': 'https://microsoftedge.microsoft.com/addons/detail/ublock-origin-lite/cimighlppcgcoapaliogpjjdehbnofhn',
                'firefox': 'https://addons.mozilla.org/firefox/addon/ublock-origin-lite/'}},
    {'key': 'mbg', 'name': 'Malwarebytes Browser Guard',
     'what': 'Helps block scam pages, fake "your PC is infected" pop-ups, phishing and card skimmers on shopping sites.',
     'ids': ('ihcjicgdanjaechkgeegckofjjedodee', 'bojobppfploabceghnmlahpoonbcbacn'),
     'ff_names': ('malwarebytes browser guard',),
     'stores': {'chrome': 'https://chromewebstore.google.com/detail/malwarebytes-browser-guar/ihcjicgdanjaechkgeegckofjjedodee',
                'edge': 'https://microsoftedge.microsoft.com/addons/detail/malwarebytes-browser-guar/bojobppfploabceghnmlahpoonbcbacn',
                'firefox': 'https://addons.mozilla.org/firefox/addon/malwarebytes/'}},
    {'key': 'bw', 'name': 'Bitwarden',
     'what': 'Free password manager. A strong, different password for every site, filled in only on the site it was saved for, which helps against look-alike phishing pages.',
     'ids': ('nngceckbapebfimnlniiiahkandclblb', 'jbkfoedolllekgbhcbcoahefnbanhhlh'),
     'ff_names': ('bitwarden',),
     'stores': {'chrome': 'https://chromewebstore.google.com/detail/bitwarden-password-manage/nngceckbapebfimnlniiiahkandclblb',
                'edge': 'https://microsoftedge.microsoft.com/addons/detail/bitwarden-password-manage/jbkfoedolllekgbhcbcoahefnbanhhlh',
                'firefox': 'https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/'}},
]
PICK_APPS = [
    {'key': 'mbapp', 'name': 'Malwarebytes (free)',
     'what': 'A second-opinion scanner to run when something feels wrong. The free version scans when you ask, so it works alongside Microsoft Defender.',
     'match': ('malwarebytes',), 'url': 'https://www.malwarebytes.com/solutions/free-antivirus'},
    {'key': 'bwapp', 'name': 'Bitwarden for Windows',
     'what': 'Your Bitwarden vault as a desktop app, with Windows Hello unlock. Sign in with the same account as the browser extension.',
     'match': ('bitwarden',), 'url': 'https://bitwarden.com/download/'},
]
PICK_BROWSERS = [('Chrome', 'chrome', r'Google\Chrome\User Data'), ('Edge', 'edge', r'Microsoft\Edge\User Data'),
                 ('Brave', 'chrome', r'BraveSoftware\Brave-Browser\User Data'), ('Vivaldi', 'chrome', r'Vivaldi\User Data')]


def _chromium_profiles(root):
    try:
        names = os.listdir(root)
    except OSError:
        return []
    return [os.path.join(root, n) for n in names
            if (n == 'Default' or n.startswith('Profile ')) and os.path.isdir(os.path.join(root, n, 'Extensions'))]


def installed_app_names():
    """DisplayName of every installed program (both registry views, machine and user). Read-only."""
    import winreg
    names = set()
    spots = [(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', winreg.KEY_WOW64_64KEY),
             (winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', winreg.KEY_WOW64_32KEY),
             (winreg.HKEY_CURRENT_USER, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 0)]
    for root, path, view in spots:
        try:
            k = winreg.OpenKey(root, path, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, sub) as sk:
                        n = winreg.QueryValueEx(sk, 'DisplayName')[0]
                    if isinstance(n, str) and n.strip():
                        names.add(n.strip().lower())
                except (OSError, ValueError):                       # (ValueError: see syscheck.reg_values)
                    pass
    return names


def security_picks():
    """Which recommended extensions are in which browser, and which apps are installed. Reads only folder
    names, Firefox's add-on list and the installed-programs list."""
    local = os.environ.get('LOCALAPPDATA', '')
    roaming = os.environ.get('APPDATA', '')
    browsers, stores, found = [], set(), {e['key']: [] for e in PICK_EXTENSIONS}
    for label, store, rel in PICK_BROWSERS:
        root = os.path.join(local, rel)
        if not os.path.isdir(root):
            continue
        browsers.append(label)
        stores.add(store)
        for prof in _chromium_profiles(root):
            for e in PICK_EXTENSIONS:
                if label not in found[e['key']] and any(os.path.isdir(os.path.join(prof, 'Extensions', i)) for i in e['ids']):
                    found[e['key']].append(label)
    ff = os.path.join(roaming, r'Mozilla\Firefox\Profiles')
    if os.path.isdir(ff):
        browsers.append('Firefox')
        stores.add('firefox')
        try:
            profs = [os.path.join(ff, n) for n in os.listdir(ff)]
        except OSError:
            profs = []
        for prof in profs:
            try:
                with open(os.path.join(prof, 'extensions.json'), encoding='utf-8') as f:
                    addons = json.load(f).get('addons', [])
            except (OSError, ValueError, AttributeError, RecursionError):
                continue
            names = {str((a.get('defaultLocale') or {}).get('name', '')).lower()
                     for a in (addons if isinstance(addons, list) else [])
                     if isinstance(a, dict) and isinstance(a.get('defaultLocale') or {}, dict)
                     and a.get('type') == 'extension' and a.get('active', True)}
            for e in PICK_EXTENSIONS:
                if 'Firefox' not in found[e['key']] and any(n.startswith(w) for n in names for w in e['ff_names']):
                    found[e['key']].append('Firefox')
    if not stores:
        stores.add('edge')                            # Edge is part of Windows even when it has never been opened
    try:
        apps = installed_app_names()
    except Exception:
        apps = None
    order = [s for s in ('chrome', 'edge', 'firefox') if s in stores]
    return {
        'ok': True,
        'browsers': browsers,
        'extensions': [{'key': e['key'], 'name': e['name'], 'what': e['what'], 'installed_in': found[e['key']],
                        'stores': order} for e in PICK_EXTENSIONS],
        'apps': [{'key': a['key'], 'name': a['name'], 'what': a['what'],
                  'installed': None if apps is None else any(m in n for n in apps for m in a['match'])} for a in PICK_APPS],
    }


KEY_LINKS = {'abusech': 'https://auth.abuse.ch/', 'virustotal': 'https://www.virustotal.com/gui/join-us'}


def pick_url(key, store=None):
    if key in KEY_LINKS:
        return KEY_LINKS[key]
    for e in PICK_EXTENSIONS:
        if e['key'] == key:
            return e['stores'].get(store)
    for a in PICK_APPS:
        if a['key'] == key:
            return a['url']
    return None


# ============================================================================= the tools object
class Tools:
    def __init__(self, emit, app_dir):
        self.emit = emit
        self.app_dir = app_dir
        self.lock = threading.Lock()
        self.updates_busy = False
        self.install_busy = False
        self.last_updates = {}              # id (lower) -> item, from the last successful scan
        self.dev_lock = threading.Lock()
        self.dev_cache = (0.0, None)
        self.temp_lock = threading.Lock()
        self.restore_busy = False
        self.last_restore = None

    # ------------------------------------------------------------------ software updates
    def _winget_args(self, base):
        return base + ['--disable-interactivity', '--accept-source-agreements']

    def updates_scan(self):
        with self.lock:
            if self.updates_busy or self.install_busy:
                return {'ok': False, 'error': 'Updates are already being checked or installed.'}
            self.updates_busy = True
        threading.Thread(target=self._scan_worker, name='winget-scan', daemon=True).start()
        return {'ok': True}

    def _scan_worker(self):
        ev = {'items': [], 'when': now_iso(), 'winget': True, 'error': ''}
        try:
            wg = find_winget()
            if not wg:
                ev.update(winget=False, error='winget (App Installer) is not installed.')
                return
            base = [wg, 'upgrade', '--include-unknown']
            rc, out, err = run_hidden(self._winget_args(base), WINGET_SCAN_TIMEOUT)
            text = out.decode('utf-8', 'replace')
            if rc not in (None, 0) and re.search(r'argument|not recognized|unrecognized', text, re.I) and '----' not in text:
                rc, out, err = run_hidden(base + ['--accept-source-agreements'], WINGET_SCAN_TIMEOUT)  # older winget
            if rc is None:
                ev['error'] = f'winget did not finish within {WINGET_SCAN_TIMEOUT} seconds.'
                return
            items, info = parse_winget_table(out)
            ev['items'] = items
            if not items and not info['no_upgrades'] and not winget_up_to_date(rc):
                if info['reported']:
                    ev['error'] = f'winget reported {info["reported"]} updates, but its list could not be read.'
                elif rc != 0:
                    ev['error'] = info['message'] or winget_error_text(rc)
            with self.lock:
                if items or not ev['error']:
                    self.last_updates = {it['id'].lower(): it for it in items}
        except Exception as e:
            ev['error'] = f'{e.__class__.__name__}: {e}'
        finally:
            with self.lock:
                self.updates_busy = False
                self.last_updates_error = ev['error']
            self.emit('updates', **ev)

    def updates_install(self, ids):
        if isinstance(ids, str):
            ids = [ids]
        if not isinstance(ids, (list, tuple)) or not ids:
            return {'ok': False, 'error': 'ids must be a non-empty list'}
        with self.lock:
            known = dict(self.last_updates)
        chosen, bad, unusable = [], [], []
        for i in list(ids)[:200]:
            it = known.get(i.lower()) if isinstance(i, str) else None
            if not it:
                bad.append(str(i)[:80])
            elif not WINGET_ID_RX.match(it['id']) or it['id'].endswith('\u2026'):
                if it not in unusable:          # listed, but winget would not find it under this id: the others can go on
                    unusable.append(it)
            elif it not in chosen:
                chosen.append(it)
        if bad:
            return {'ok': False, 'error': 'Not in the last update scan (scan again): ' + ', '.join(bad)}
        if not chosen:
            return {'ok': False, 'error': 'winget did not give the full id of ' + ', '.join(it['name'][:80] for it in unusable)
                    + '. Update by hand.'}
        wg = find_winget()
        if not wg:
            return {'ok': False, 'error': 'winget (App Installer) is not installed.'}
        with self.lock:
            if self.updates_busy or self.install_busy:
                return {'ok': False, 'error': 'Updates are already being checked or installed.'}
            self.install_busy = True
        threading.Thread(target=self._install_worker, args=(wg, chosen, unusable), name='winget-install', daemon=True).start()
        return {'ok': True, 'count': len(chosen)}

    def _install_worker(self, wg, chosen, unusable=()):
        results = []
        try:
            for it in unusable:
                said = {'id': it['id'], 'message': 'winget did not give the full id of this app. Update it by hand.'}
                self.emit('update_progress', state='failed', **said)
                results.append(dict(said, name=it['name'], ok=False))
            for it in chosen:
                pid = it['id']
                self.emit('update_progress', id=pid, state='running', message=f'Updating {it["name"]}...')
                args = [wg, 'upgrade', '--id', pid, '--exact', '--silent', '--accept-source-agreements',
                        '--accept-package-agreements', '--disable-interactivity']
                if str(it.get('source') or '').lower() in ('winget', 'msstore'):
                    # only from the source the update was listed under: another configured source that offers a
                    # package with the same id must not be the one that gets installed
                    args += ['--source', str(it['source']).lower()]
                if str(it.get('current', '')).lower() == 'unknown':
                    args.append('--include-unknown')          # winget skips packages with an unknown version otherwise
                try:
                    rc, out, _ = run_hidden(args, WINGET_INSTALL_TIMEOUT)
                except OSError as e:
                    rc, out = -1, str(e).encode()
                lines = [l.strip() for l in clean_output(out) if l.strip() and not set(l.strip()) <= set('-\\|/ ')]
                good = next((l for l in lines if re.search(r'successfully installed|successfully upgraded', l, re.I)), '')
                if rc == 0:
                    msg = good or 'Updated.'
                    if any(re.search(r'restart', l, re.I) for l in lines):
                        msg += ' A restart may be needed to finish.'
                    state = 'done'
                elif rc is None:
                    state, msg = 'failed', (f'Timed out after {WINGET_INSTALL_TIMEOUT // 60} minutes; '
                                            'the installer may still be running.')
                else:
                    state = 'failed'
                    msg = (lines[-1] if lines else '') or winget_error_text(rc)
                    if lines and winget_error_text(rc).startswith('winget exit code'):
                        msg += f' ({winget_error_text(rc)})'
                self.emit('update_progress', id=pid, state=state, message=msg[:400])
                results.append({'id': pid, 'name': it['name'], 'ok': state == 'done', 'message': msg[:400]})
                if state == 'done':
                    with self.lock:
                        self.last_updates.pop(pid.lower(), None)
        except Exception as e:
            results.append({'id': '', 'name': '', 'ok': False, 'message': f'{e.__class__.__name__}: {e}'})
        finally:
            with self.lock:
                self.install_busy = False
            self.emit('updates_done', results=results, done=sum(1 for r in results if r['ok']),
                      failed=sum(1 for r in results if not r['ok']))

    # ------------------------------------------------------------------ device security
    def device_security(self, refresh=False):
        with self.dev_lock:                         # concurrent callers wait for one query and share it
            t, cached = self.dev_cache
            if cached is not None and not refresh and time.time() - t < DEVICE_CACHE_SECONDS:
                return dict(cached, cached=True)
            try:
                rc, out = run_ps(DEVICE_PS, DEVICE_PS_TIMEOUT)
                d = json_from(out)
                err = '' if d else ('timed out' if rc is None else 'no answer from PowerShell')
            except Exception as e:
                d, err = {}, f'{e.__class__.__name__}: {e}'
            items = device_items(d, read_secure_boot(), read_reboot_pending(), read_firewall_registry())
            res = {'ok': True, 'items': items, 'when': now_iso()}
            if err:
                res['warning'] = f'Some checks could not run ({err}).'
            self.dev_cache = (time.time(), res)
            return dict(res, cached=False)

    # ------------------------------------------------------------------ Wi-Fi
    @staticmethod
    def wifi_check():
        try:
            rc, out, err = run_hidden([V.sys_exe('netsh.exe'), 'wlan', 'show', 'interfaces'], 20)
        except OSError as e:
            return {'ok': False, 'error': f'netsh could not run: {e}'}
        if rc is None:
            return {'ok': False, 'error': 'netsh did not answer in time.'}
        return wifi_verdict(decode_console(out + b'\n' + err))

    # ------------------------------------------------------------------ temporary files
    @staticmethod
    def temp_size(path=None):
        root = temp_root(path)
        b, n = temp_measure(root)
        return {'ok': True, 'bytes': b, 'files': n, 'path': root}

    def temp_clean(self, path=None):
        """path is for tests only; the js_api wrapper never passes one."""
        try:
            root = temp_root(path)
        except ValueError as e:
            return {'ok': False, 'error': str(e)}
        if not self.temp_lock.acquire(blocking=False):
            return {'ok': False, 'error': 'Temporary files are already being cleaned.'}
        try:
            r = temp_delete(root)
        finally:
            self.temp_lock.release()
        return {'ok': True, 'freed': r['freed'], 'skipped': r['skipped'], 'deleted': r['deleted'],
                'folders': r['folders'], 'path': root}

    # ------------------------------------------------------------------ restore point
    def drop_old_files(self):
        """Removes what earlier versions left in the tools folder (scripts and result files). Done here, as the
        user, never by an elevated script."""
        d = os.path.join(self.app_dir, 'tools')
        for old in ('restore-point.ps1', 'offline-scan.ps1', 'restore-point-result.json', 'offline-scan-result.json'):
            try:
                os.remove(os.path.join(d, old))
            except OSError:
                pass

    def restore_point(self):
        with self.lock:
            if self.restore_busy:
                return {'ok': False, 'error': 'A restore point is already being made.'}
            self.restore_busy = True
        self.drop_old_files()
        threading.Thread(target=self._restore_worker, name='restore-point', daemon=True).start()
        return {'ok': True, 'note': RESTORE_NOTE}

    def _restore_worker(self, verb='runas'):
        ev = {'ok': False, 'state': 'failed', 'message': ''}
        try:
            state, val = V.run_as_admin(RESTORE_PS, wait=RESTORE_TIMEOUT, verb=verb)
            if state == 'cancelled':
                ev.update(state='cancelled', message='The admin prompt was cancelled, so no restore point was made.')
                return
            if state == 'timeout':
                ev['message'] = 'No answer from the restore point script within 15 minutes.'
                return
            if state == 'error':
                ev['message'] = f'Windows could not start PowerShell as administrator: {val}'
                return
            if state != 'done' or val not in RESTORE_CODES:
                ev['message'] = 'The restore point script did not report back.'
                return
            ev.update(ok=val == 0, state=RESTORE_CODES[val][0], message=RESTORE_CODES[val][1])
            if ev['state'] == 'limited':
                ev['message'] = ('Windows skipped it: a restore point was already made in the last 24 hours, and Windows '
                                 'allows one per day by default. The existing one can still be used.')
        except Exception as e:
            ev['message'] = f'{e.__class__.__name__}: {e}'
        finally:
            with self.lock:
                self.restore_busy = False
                self.last_restore = dict(ev)
            self.emit('restore_point', **ev)

    # ------------------------------------------------------------------ Microsoft Defender Offline scan
    def offline_scan(self):
        """Asks Windows (with an admin prompt) to restart into the Defender Offline scan. The UI warns first."""
        with self.lock:
            if getattr(self, 'offline_busy', False):
                return {'ok': False, 'error': 'Already starting.'}
            self.offline_busy = True
        self.drop_old_files()
        threading.Thread(target=self._offline_worker, name='offline-scan', daemon=True).start()
        return {'ok': True}

    def _offline_worker(self, verb='runas'):
        ev = {'ok': False, 'state': 'failed', 'message': ''}
        try:
            state, val = V.run_as_admin(OFFLINE_PS, wait=300, verb=verb)
            if state == 'cancelled':
                ev.update(state='cancelled', message='The admin prompt was cancelled, so nothing changed.')
                return
            if state == 'error':
                ev['message'] = f'Windows could not start PowerShell as administrator: {val}'
                return
            if state == 'done' and val == 0:
                ev.update(ok=True, state='started', message='Windows is restarting into the Microsoft Defender Offline scan.')
            else:
                ev['message'] = ('Windows did not start the offline scan. Try it from Windows Security > Virus & threat '
                                 'protection > Scan options > Microsoft Defender Antivirus (offline scan).')
        except Exception as e:
            ev['message'] = f'{e.__class__.__name__}: {e}'
        finally:
            with self.lock:
                self.offline_busy = False
            self.emit('offline_scan', **ev)

    # ------------------------------------------------------------------ Windows Settings
    @staticmethod
    def open_settings(page):
        uri = SETTINGS_PAGES.get(page) if isinstance(page, str) else None
        if not uri and isinstance(page, str) and page in SETTINGS_PAGES.values():
            uri = page                                # the same fixed list, given as its ms-settings: URI
        if not uri:
            return {'ok': False, 'error': f'unknown settings page: {str(page)[:40]}'}
        os.startfile(uri)
        return {'ok': True, 'uri': uri}

    # ------------------------------------------------------------------ the extensions that are installed
    _extensions = None                  # what they looked like the last time

    def my_extensions(self, quick=False):
        """Which extensions are in which browser, and is one of them malware. quick: only when that takes no longer than a second, since their
        scripts were read before."""
        import engine as E
        import extwatch
        import syscheck as S
        known = self._extensions or extwatch.remembered(os.path.join(E.APP_DIR, 'extensions.json'))
        if quick and not known:
            return {'ok': True, 'later': True, 'items': []}
        items, self._extensions = extwatch.overview(S.audit_extensions, known)
        return {'ok': True, 'later': False, 'items': items}

    # ------------------------------------------------------------------ recommended add-ons
    @staticmethod
    def security_picks():
        return security_picks()

    @staticmethod
    def open_pick(key, store=None):
        url = pick_url(key, store) if isinstance(key, str) and (store is None or isinstance(store, str)) else None
        if not url or not url.startswith('https://'):
            return {'ok': False, 'error': 'unknown add-on link'}
        os.startfile(url)
        return {'ok': True, 'url': url}
