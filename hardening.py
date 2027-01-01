# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Windows hardening: the settings Ellis can tighten, the script that applies them, and the undo script.

Both scripts run as administrator from memory (see elevate.py). Before changing anything, the hardening script saves the
current value of each setting it changes in HKLM\\SOFTWARE\\Ellis\\Hardening, which only administrators can change; Undo
checks every saved value against HARDEN_BACKUP before using it. Used by the app and by the uninstaller, so it needs
nothing but the standard library and elevate.py.
"""
import os
import json

import elevate as V


# ----------------------------------------------------------------------------- hardening
ASR_RECOMMENDED = [  # (id, action, label). Action 1 = block, 6 = warn (you can click to allow), 2 = audit only
    ('56a863a9-875e-4185-98a7-b882c64b5ce5', 1, 'Block abuse of exploited vulnerable signed drivers'),
    ('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 1, 'Block credential stealing from LSASS'),
    ('d4f940ab-401b-4efc-aadc-ad5f3c50688a', 1, 'Block Office apps from creating child processes'),
    ('3b576869-a4ec-4529-8536-b80a7769e899', 1, 'Block Office apps from creating executable content'),
    ('75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', 1, 'Block Office apps from injecting into other processes'),
    ('26190899-1602-49e8-8b27-eb1d0a1ce869', 1, 'Block Office communication apps from creating child processes'),
    ('92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', 1, 'Block Win32 API calls from Office macros'),
    ('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', 1, 'Block executable content from email and webmail'),
    ('d3e037e1-3eb8-44c8-a917-57927947596d', 1, 'Block JavaScript/VBScript from launching downloaded executables'),
    ('5beb7efe-fd9a-4556-801d-275e5ffc04cc', 1, 'Block execution of potentially obfuscated scripts'),
    ('7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', 1, 'Block Adobe Reader from creating child processes'),
    ('e6db77e5-3df2-4cf1-b95a-636979351e5b', 1, 'Block persistence through WMI event subscription'),
    ('b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 1, 'Block untrusted and unsigned processes that run from USB'),
    ('c1db55ab-c21a-4637-bb3f-a12568109d35', 1, 'Use advanced protection against ransomware'),
    ('c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb', 1, 'Block use of copied or impersonated system tools'),
    ('33ddedf1-c6e0-47cb-833e-de6133960387', 1, 'Block rebooting machine in Safe Mode'),
    ('01443614-cd74-433a-b99e-2ecdc07bfc25', 6, 'Warn before running brand-new/rare programs (prevalence rule)'),
    ('d1e49aac-8f56-4280-b9ba-993a6d77406c', 2, 'Log (audit) process creation from PSExec/WMI'),
]

HARDEN_ITEMS = [  # key, label, default, PowerShell
    ('defender', 'Defender: block unwanted apps, network protection, strong cloud blocking, sample submission', True,
     "Set-MpPreference -PUAProtection Enabled -EnableNetworkProtection Enabled -MAPSReporting Advanced "
     "-SubmitSamplesConsent SendSafeSamples -CloudExtendedTimeout 50 -DisableBlockAtFirstSeen $false "
     "-DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -ScanAvgCPULoadFactor 30 -ErrorAction Stop; "
     "if ($mp -and @(4,6) -contains [int]$mp.CloudBlockLevel) { Write-Host '   CloudBlockLevel is already stricter: left as it is' } "
     "else { Set-MpPreference -CloudBlockLevel High -ErrorAction Stop }"),
    ('asr', 'Attack-surface-reduction rules (18 rules; the "rare program" rule only warns)', True, None),
    ('driverblock', 'Microsoft vulnerable-driver blocklist', True,
     "Set-GReg 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config' VulnerableDriverBlocklistEnable 1 DWord"),
    ('smartscreen', 'SmartScreen for downloaded apps and files', True,
     "Set-GReg 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer' SmartScreenEnabled 'Warn' String"),
    ('firewall', 'Firewall on for all networks', True, 'Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop'),
    ('autorun', 'Disable AutoRun on all drives (USB autorun attacks)', True,
     "Set-GReg 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' NoDriveTypeAutoRun 255 DWord"),
    ('smb1', 'Remove old SMBv1 file sharing', True,
     "Remove-GFeature 'SMB1Protocol'"),
    ('ps2', 'Remove PowerShell 2.0 (used to bypass modern script scanning)', True,
     "Remove-GFeature 'MicrosoftWindowsPowerShellV2Root'"),
    ('pslog', 'Record PowerShell script activity in the event log', True,
     "Set-GReg 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' EnableScriptBlockLogging 1 DWord"),
    ('uac', 'UAC: always ask on the secure desktop', True,
     "Set-GReg 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' EnableLUA 1 DWord; "
     "Set-GReg 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' ConsentPromptBehaviorAdmin 2 DWord; "
     "Set-GReg 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' PromptOnSecureDesktop 1 DWord"),
    # Not while somebody works on this PC through Remote Desktop: that person could not come back to undo it. Windows keeps the
    # number of the session at the PC itself in GlassSessionId.
    ('rdp', 'Turn off Remote Desktop', True,
     "$here = Get-GRegVal 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' GlassSessionId; "
     "if ($null -ne $here -and [int]$here -ne (Get-Process -Id $PID).SessionId) "
     "{ throw 'you are using this PC through Remote Desktop now, so it stays on. Do this at the PC itself' }; "
     "Set-GReg 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 1 DWord"),
    # Only Windows 11 22H2 (build 22621) and newer act on 2, "on without a firmware lock". Older ones need 1, which Undo
    # could not take back from the firmware, so there nothing is changed and the step says why.
    ('lsa', 'Local Security Authority protection (makes stealing passwords from memory harder; needs Windows 11 22H2 or newer and a restart)', False,
     "if ([int](Get-GRegVal 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' CurrentBuildNumber) -lt 22621) "
     "{ throw 'this needs Windows 11 22H2 or newer, so it was not changed' }; "
     "Set-GReg 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' RunAsPPL 2 DWord"),
    ('cfa', 'Ransomware protection / controlled folder access (games may need allowing)', False,
     'Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction Stop'),
    ('hvci', 'Memory integrity / core isolation (some RGB & anti-cheat drivers refuse it; needs restart)', False,
     "Set-GReg 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity' Enabled 1 DWord"),
    ('exploit', 'Exploit protection: keep DEP, SEHOP, CFG and ASLR on for every program (the Windows defaults)', True,
     'Set-ProcessMitigation -System -Enable DEP,SEHOP,CFG,BottomUp,HighEntropy -ErrorAction Stop'),
    ('wsh', 'Disable Windows Script Host (.vbs/.js files) - stops the malware that needs it', False,
     "Set-GReg 'HKLM:\\SOFTWARE\\Microsoft\\Windows Script Host\\Settings' Enabled 0 DWord"),
]

# Every setting the hardening items change, so Undo can put each one back the way it was before Ellis first changed it.
# The backup lives in HKLM\SOFTWARE\Ellis\Hardening, which only administrators can change, and Undo checks every saved
# value against this list (fixed inside the script) before using it. `off` marks protections Undo never switches off:
# if one was off before, Undo leaves it on and says so.
HARDEN_KEY = r'HKLM:\SOFTWARE\Ellis\Hardening'
HARDEN_KEY_WINREG = r'SOFTWARE\Ellis\Hardening'
_POL_SYS = r'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
HARDEN_BACKUP = [  # id, item, kind ('mp' Defender preference, 'reg' registry value, 'fw' firewall profile), where, name, check, off
    ('mp.PUAProtection', 'defender', 'mp', '', 'PUAProtection', ('int', 0, 2), None),
    ('mp.EnableNetworkProtection', 'defender', 'mp', '', 'EnableNetworkProtection', ('int', 0, 2), None),
    ('mp.MAPSReporting', 'defender', 'mp', '', 'MAPSReporting', ('int', 0, 2), None),
    ('mp.SubmitSamplesConsent', 'defender', 'mp', '', 'SubmitSamplesConsent', ('int', 0, 3), None),
    ('mp.CloudBlockLevel', 'defender', 'mp', '', 'CloudBlockLevel', ('set', 0, 1, 2, 4, 6), None),
    ('mp.CloudExtendedTimeout', 'defender', 'mp', '', 'CloudExtendedTimeout', ('int', 0, 50), None),
    ('mp.ScanAvgCPULoadFactor', 'defender', 'mp', '', 'ScanAvgCPULoadFactor', ('int', 0, 100), None),       # 0: no limit
    ('mp.DisableBlockAtFirstSeen', 'defender', 'mp', '', 'DisableBlockAtFirstSeen', ('bool',), True),
    ('mp.DisableBehaviorMonitoring', 'defender', 'mp', '', 'DisableBehaviorMonitoring', ('bool',), True),
    ('mp.DisableIOAVProtection', 'defender', 'mp', '', 'DisableIOAVProtection', ('bool',), True),
    ('mp.DisableScriptScanning', 'defender', 'mp', '', 'DisableScriptScanning', ('bool',), True),
    ('mp.EnableControlledFolderAccess', 'cfa', 'mp', '', 'EnableControlledFolderAccess', ('int', 0, 6), None),
    ('reg.driverblock', 'driverblock', 'reg', r'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config',
     'VulnerableDriverBlocklistEnable', ('int', 0, 1), None),
    ('reg.smartscreen', 'smartscreen', 'reg', r'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer',
     'SmartScreenEnabled', ('str', 'Off', 'Warn', 'Prompt', 'RequireAdmin', 'Block'), None),
    ('reg.autorun', 'autorun', 'reg', r'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
     'NoDriveTypeAutoRun', ('int', 0, 255), None),
    ('reg.pslog', 'pslog', 'reg', r'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging',
     'EnableScriptBlockLogging', ('int', 0, 1), None),
    ('reg.uac.lua', 'uac', 'reg', _POL_SYS, 'EnableLUA', ('int', 0, 1), 0),
    ('reg.uac.consent', 'uac', 'reg', _POL_SYS, 'ConsentPromptBehaviorAdmin', ('int', 0, 5), None),
    ('reg.uac.secure', 'uac', 'reg', _POL_SYS, 'PromptOnSecureDesktop', ('int', 0, 1), None),
    ('reg.rdp', 'rdp', 'reg', r'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections', ('int', 0, 1), None),
    ('reg.lsa', 'lsa', 'reg', r'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL', ('int', 0, 2), None),
    ('reg.hvci', 'hvci', 'reg', r'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity',
     'Enabled', ('int', 0, 1), None),
    ('reg.wsh', 'wsh', 'reg', r'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings', 'Enabled', ('int', 0, 1), None),
    # Set-ProcessMitigation -System keeps every system-wide setting in this one binary value; saving it whole means
    # Undo restores exactly what was there, including settings Ellis doesn't touch (or removes it if there was none).
    ('reg.mitigation', 'exploit', 'reg', r'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel',
     'MitigationOptions', ('bin', 64), None),
    ('fw.Domain', 'firewall', 'fw', '', 'Domain', ('bool',), False),
    ('fw.Private', 'firewall', 'fw', '', 'Private', ('bool',), False),
    ('fw.Public', 'firewall', 'fw', '', 'Public', ('bool',), False),
]
HARDEN_OFF_LABELS = {'mp.DisableBlockAtFirstSeen': 'Defender block at first sight',
                     'mp.DisableBehaviorMonitoring': 'Defender behaviour monitoring',
                     'mp.DisableIOAVProtection': 'Defender scanning of downloads and attachments',
                     'mp.DisableScriptScanning': 'Defender script scanning', 'reg.uac.lua': 'User Account Control',
                     'fw.Domain': 'firewall (domain networks)', 'fw.Private': 'firewall (private networks)',
                     'fw.Public': 'firewall (public networks)'}
ASR_ACTION_WORD = {1: 'Enabled', 6: 'Warn', 2: 'AuditMode'}

# Values that are stricter than what Ellis sets, so Apply leaves them alone. Without this a click on "Harden" loosened
# a PC that its owner had already locked down further.
STRICTER = {'mp.CloudBlockLevel': (4, 6), 'reg.smartscreen': ('RequireAdmin', 'Block'), 'reg.uac.consent': (1,), 'reg.lsa': (1,)}
ASR_RANK = {0: 0, 5: 0, 2: 1, 6: 2, 1: 3}           # off / not set, audit, warn, block


def _unless(hid, cmd):
    """cmd, but skipped (and said) when the setting already has one of its STRICTER values."""
    where, name = next((w, n) for h, i, k, w, n, c, o in HARDEN_BACKUP if h == hid)
    vals = ','.join(V.ps_quote(str(v)) for v in STRICTER[hid])
    return (f'if (@({vals}) -contains "$(Get-GRegVal {V.ps_quote(where)} {V.ps_quote(name)})") '
            f'{{ Write-Host {V.ps_quote("   " + name + " is already stricter: left as it is")} }} else {{ {cmd} }}')


HARDEN_COMMON = r"""
$ErrorActionPreference = 'Continue'
# Stop-G ends the script with a result code (Ellis defines it; this one is for a copy run by hand).
if (-not (Get-Command Stop-G -ErrorAction SilentlyContinue)) { function global:Stop-G($n) { exit $n } }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'Run this as administrator.'; Stop-G 1 }
$K = 'HKLM:\SOFTWARE\Ellis\Hardening'
function Get-GRegVal($k, $n) { try { (Get-ItemProperty -LiteralPath $k -Name $n -ErrorAction Stop).$n } catch { $null } }
# Creates the key only when it is missing: New-Item -Force on an existing key would wipe every value in it.
function Set-GReg($k, $n, $v, $t) {
  if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force -ErrorAction Stop | Out-Null }
  Set-ItemProperty -LiteralPath $k -Name $n -Value $v -Type $t -ErrorAction Stop
}
# Removes an optional Windows feature and says what happened. A feature this Windows does not have, or that is already
# removed, is not a failure; a removal that Windows refuses is, and is reported like any other step that fails.
function Remove-GFeature($n) {
  $f = Get-WindowsOptionalFeature -Online -FeatureName $n -ErrorAction SilentlyContinue
  if (-not $f) { Write-Host '   not part of this Windows, so there is nothing to remove'; return }
  if ("$($f.State)" -like 'Disabled*') { Write-Host '   already removed'; return }
  Disable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart -ErrorAction Stop | Out-Null
}
$bk = @{ s = @{}; asr = @{} }
function Read-GBackup($json) {
  if (-not $json) { return }
  $o = $json | ConvertFrom-Json -ErrorAction Stop
  if ($o.s) { foreach ($p in $o.s.PSObject.Properties) { if (-not $bk.s.ContainsKey($p.Name)) { $bk.s[$p.Name] = $p.Value } } }
  if ($o.asr) { foreach ($p in $o.asr.PSObject.Properties) { if (-not $bk.asr.ContainsKey($p.Name)) { $bk.asr[$p.Name] = $p.Value } } }
}
function Test-GInt($v, $lo, $hi) { ($v -is [int] -or $v -is [long] -or $v -is [byte] -or $v -is [uint32]) -and $v -ge $lo -and $v -le $hi }
"""


def _ps_check(check):
    """PowerShell test of $v for one HARDEN_BACKUP check."""
    kind = check[0]
    if kind == 'int':
        return f'(Test-GInt $v {check[1]} {check[2]})'
    if kind == 'set':
        return f'((Test-GInt $v 0 255) -and (@({",".join(str(x) for x in check[1:])}) -contains [int]$v))'
    if kind == 'str':
        return f'(($v -is [string]) -and (@({",".join(V.ps_quote(x) for x in check[1:])}) -contains $v))'
    if kind == 'bin':
        return (f'(($v -is [array]) -and $v.Count -ge 1 -and $v.Count -le {check[1]} -and '
                f'-not @($v | Where-Object {{ -not (Test-GInt $_ 0 255) }}).Count)')
    return '($v -is [bool])'


def _ps_lit(v):
    return '$true' if v is True else '$false' if v is False else str(int(v))


def legacy_backup(folder):
    """The backup older versions of Ellis kept in a file, converted to the current format, or None.
    Kept only so the file can be recognised and described: Ellis no longer acts on it (see _legacy_lines)."""
    try:
        with open(os.path.join(folder, 'hardening-backup.json'), encoding='utf-8-sig') as f:
            old = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(old, dict):
        return None
    s, asr = {}, {}
    for hid, item, kind, where, name, check, off in HARDEN_BACKUP:
        if kind == 'mp' and name in old:
            s[hid] = {'v': old[name]}
    for row in old.get('reg') or []:
        if isinstance(row, list) and len(row) == 3:
            for hid, item, kind, where, name, check, off in HARDEN_BACKUP:
                if kind == 'reg' and str(row[0]).lower() == where.lower() and row[1] == name:
                    s[hid] = {'v': row[2]}
    ids = [str(x).lower() for x in old.get('AsrIds') or []]
    acts = list(old.get('AsrActions') or [])
    if 'AsrIds' in old:
        have = {i: acts[n] for n, i in enumerate(ids) if n < len(acts)}
        for rid, a, label in ASR_RECOMMENDED:
            asr[rid] = have.get(rid, -1)
    return {'s': s, 'asr': asr}


LEGACY_NAME, LEGACY_DONE = 'hardening-backup.json', 'hardening-backup.imported.json'


def _legacy_lines(folder):
    r"""Always empty. Early versions kept the backup of the original settings in a file in Ellis's data folder, and
    Undo used to feed that file to the administrator script. Any program running as the user can write that file,
    so it could choose which settings an Undo would put "back". The backup Ellis trusts is the one in
    HKLM\SOFTWARE\Ellis\Hardening, which only an administrator can write. The old file is never read into a script
    again; retire_legacy_backup renames it so it is kept for the user to look at."""
    return [], []


def retire_legacy_backup(folder):
    """Call once a hardening or undo script that carried the old file backup has started: renames the file so it is
    not offered again. Done as the user, by Ellis, not by the administrator script: an elevated delete in a folder
    any program can redirect would delete whatever that program pointed it at. The renamed file is kept (a copy of
    the settings as they were), and Ellis never reads it again."""
    src, dst = os.path.join(folder, LEGACY_NAME), os.path.join(folder, LEGACY_DONE)
    try:
        if os.path.isfile(src) and not os.path.islink(src):
            os.replace(src, dst)
            return True
    except OSError:
        pass
    return False


def save_reg_line(hid, where, name, check):
    """PowerShell that saves one registry value into the backup (a binary value as a list of numbers, so it reads
    back the same way in any PowerShell version)."""
    get = f'(Get-GRegVal {V.ps_quote(where)} {V.ps_quote(name)})'
    if check[0] == 'bin':
        return (f'$b = {get}; if ($null -eq $b) {{ Save-G {V.ps_quote(hid)} $null }} '
                f'else {{ Save-G {V.ps_quote(hid)} @($b | ForEach-Object {{ [int]$_ }}) }}')
    return f'Save-G {V.ps_quote(hid)} {get}'


def undo_reg_lines(hid, where, name, check):
    """PowerShell that puts one saved registry value back ($v holds it), or removes the value if there was none."""
    q = V.ps_quote(hid)
    typ = {'str': 'String', 'bin': 'Binary'}.get(check[0], 'DWord')
    val = '([byte[]]@($v | ForEach-Object { [byte]$_ }))' if check[0] == 'bin' else '$v'
    return [f'  if ($null -eq $v) {{ Remove-ItemProperty -LiteralPath {V.ps_quote(where)} -Name {V.ps_quote(name)} -ErrorAction SilentlyContinue }}',
            f'  elseif {_ps_check(check)} {{ try {{ Set-GReg {V.ps_quote(where)} {V.ps_quote(name)} {val} {typ} }} '
            f'catch {{ $left[{q}] = $bk.s[{q}]; Write-Host "   could not restore {name}: $_" }} }}',
            f'  else {{ $bad += {q} }}']


def build_harden_script(choices, folder):
    """The hardening script for the ticked items. It saves the current value of every setting it is about to
    change (unless an earlier run already saved it), stores that in HKLM, and only then makes the changes."""
    read_legacy, drop_legacy = _legacy_lines(folder)
    L = ['# Ellis hardening script. Ellis runs it from memory as administrator; this copy is only for reading.',
         HARDEN_COMMON,
         "try { Read-GBackup (Get-GRegVal $K 'Backup') } catch { Write-Host \"The saved backup could not be read, so nothing was changed: $_\"; Stop-G 3 }",
         *read_legacy,
         'function Save-G($id, $v) { if (-not $bk.s.ContainsKey($id)) { $bk.s[$id] = @{ v = $v } } }',
         '$mp = $null; foreach ($wait in 0,2,4) { Start-Sleep -Seconds $wait; try { $mp = Get-MpPreference -ErrorAction Stop; break } catch { } }']
    for hid, item, kind, where, name, check, off in HARDEN_BACKUP:
        if not choices.get(item):
            continue
        if kind == 'mp':
            L.append(f'if ($mp) {{ Save-G {V.ps_quote(hid)} $mp.{name} }}')
        elif kind == 'reg':
            L.append(save_reg_line(hid, where, name, check))
        else:
            L.append(f'$f = Get-NetFirewallProfile -Name {V.ps_quote(name)} -ErrorAction SilentlyContinue; '
                     f'if ($f) {{ Save-G {V.ps_quote(hid)} ([string]$f.Enabled -eq \'True\') }}')
    if choices.get('asr'):
        ours = ','.join(V.ps_quote(i) for i, a, l in ASR_RECOMMENDED)
        L.append('$cur = @{}; if ($mp) { $ids = @($mp.AttackSurfaceReductionRules_Ids); $acts = @($mp.AttackSurfaceReductionRules_Actions); '
                 'for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $cur[([string]$ids[$i]).ToLower()] = [int]$acts[$i] } } }')
        # only when Defender answered: otherwise "not set" would be a guess, and Undo would remove rules the owner had
        L.append(f'if ($mp) {{ foreach ($id in @({ours})) {{ if (-not $bk.asr.ContainsKey($id)) {{ '
                 'if ($cur.ContainsKey($id)) { $bk.asr[$id] = $cur[$id] } else { $bk.asr[$id] = -1 } } } }')
    L.append('if ($bk.s.Count -or $bk.asr.Count) {')           # an empty backup would offer an Undo with nothing in it
    L.append("try { if (-not (Test-Path -LiteralPath $K)) { New-Item -Path $K -Force -ErrorAction Stop | Out-Null }; "
             "Set-ItemProperty -LiteralPath $K -Name Backup -Value ($bk | ConvertTo-Json -Depth 6 -Compress) -Type String -ErrorAction Stop } "
             "catch { Write-Host \"Your current settings could not be saved, so nothing was changed: $_\"; Stop-G 2 }")
    L += drop_legacy
    L.append("Write-Host 'Your current settings are saved, so Undo in Ellis can put them back.'")
    L.append('}')
    L.append('$failed = 0')
    for key, label, default, cmd in HARDEN_ITEMS:
        if not choices.get(key):
            continue
        L.append(f'Write-Host {V.ps_quote("-> " + label)}')
        if key == 'asr':
            ids = ','.join(V.ps_quote(i) for i, a, l in ASR_RECOMMENDED)
            acts = ','.join(V.ps_quote(ASR_ACTION_WORD[a]) for i, a, l in ASR_RECOMMENDED)
            rank = '; '.join(f'{k} = {v}' for k, v in ASR_RANK.items())
            nums = ','.join(str(a) for i, a, l in ASR_RECOMMENDED)
            cmd = (f'$rank = @{{ {rank} }}; $ids = @({ids}); $acts = @({acts}); $nums = @({nums}); $si = @(); $sa = @(); '
                   'for ($i = 0; $i -lt $ids.Count; $i++) { $now = 0; if ($cur.ContainsKey($ids[$i])) { $now = [int]$rank[[int]$cur[$ids[$i]]] }; '
                   'if ($now -lt $rank[$nums[$i]]) { $si += $ids[$i]; $sa += $acts[$i] } }; '
                   'if ($si.Count) { Add-MpPreference -AttackSurfaceReductionRules_Ids $si -AttackSurfaceReductionRules_Actions $sa -ErrorAction Stop } '
                   "else { Write-Host '   every rule is already on, or stricter' }")
        elif key in ('smartscreen', 'lsa'):
            cmd = _unless('reg.' + key, cmd)
        elif key == 'uac':
            parts = cmd.split('; ')
            cmd = '; '.join(_unless('reg.uac.consent', p) if 'ConsentPromptBehaviorAdmin' in p else p for p in parts)
        if key in ('defender', 'asr', 'cfa'):       # what Ellis cannot read it cannot save for Undo, nor see that it is stricter
            cmd = "if (-not $mp) { throw 'Defender did not say what is set now, so nothing of it was changed' }; " + cmd
        L.append(f'try {{ {cmd} }} catch {{ $failed++; Write-Host "   could not apply: $_" }}')
    L.append("Write-Host ''; if ($failed) { Write-Host \"Done, but $failed of the steps above could not be applied. Their lines "
             "say why; the rest are in place.\" } else { Write-Host 'Done.' }")
    L.append("Write-Host 'Restart the PC to finish. If anything misbehaves, use Undo on the Harden Windows page in Ellis.'")
    return '\n'.join(L) + '\n'


def build_undo_script(folder):
    """Puts back each saved setting. Every value is checked against HARDEN_BACKUP first; anything else in the backup
    is ignored. Only the attack-surface rules Ellis adds are touched. Protections Ellis never switches off are left on."""
    read_legacy, drop_legacy = _legacy_lines(folder)
    L = ['# Ellis undo script. Ellis runs it from memory as administrator; this copy is only for reading.',
         HARDEN_COMMON,
         "try { Read-GBackup (Get-GRegVal $K 'Backup') } catch { Write-Host \"The saved backup could not be read, so nothing was changed: $_\"; Stop-G 3 }",
         *read_legacy,
         "if (-not $bk.s.Count -and -not $bk.asr.Count) { 'No backup found - nothing to undo.'; Stop-G 0 }",
         '$left = @{}; $asrLeft = @{}; $bad = @(); $kept = @(); $mpa = @{}; $mpIds = @()']
    for hid, item, kind, where, name, check, off in HARDEN_BACKUP:
        q = V.ps_quote(hid)
        L.append(f'if ($bk.s.ContainsKey({q})) {{ $v = $bk.s[{q}].v')
        if off is not None:
            L.append(f'  if ($v -is [bool] -or $v -is [int]) {{ if ($v -eq {_ps_lit(off)}) {{ $kept += {V.ps_quote(HARDEN_OFF_LABELS[hid])} }} }}')
        elif kind == 'mp':
            L.append(f'  if {_ps_check(check)} {{ $mpa[{V.ps_quote(name)}] = $v; $mpIds += {q} }} else {{ $bad += {q} }}')
        else:
            L += undo_reg_lines(hid, where, name, check)
        L.append('}')
    L.append('if ($mpa.Count) { try { Set-MpPreference @mpa -ErrorAction Stop } catch { '
             'foreach ($i in $mpIds) { $left[$i] = $bk.s[$i] }; Write-Host "   could not restore the Defender settings: $_" } }')
    ours = ','.join(V.ps_quote(i) for i, a, l in ASR_RECOMMENDED)
    # $cur stays $null when Defender does not answer: then nobody knows whether a rule is on, so it stays saved
    L.append('$cur = $null; $silent = $false')
    L.append('if (@($bk.asr.Values) -contains -1) { foreach ($wait in 0,2,4) { Start-Sleep -Seconds $wait; '
             'try { $cur = @((Get-MpPreference -ErrorAction Stop).AttackSurfaceReductionRules_Ids | '
             'Where-Object { $_ } | ForEach-Object { ([string]$_).ToLower() }); break } catch { } } }')
    L.append(f'foreach ($id in @({ours})) {{ if ($bk.asr.ContainsKey($id)) {{ $a = $bk.asr[$id]; try {{ '
             'if ($a -eq -1) { if ($null -eq $cur) { $asrLeft[$id] = $a; $silent = $true } elseif ($cur -contains $id) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $id -ErrorAction Stop } } '
             'elseif (Test-GInt $a 0 6) { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions ([int]$a) -ErrorAction Stop } '
             "} catch { $asrLeft[$id] = $a; Write-Host \"   could not restore attack-surface rule ${id}: $_\" } } }")
    L.append("if ($silent) { Write-Host '   Defender did not say which attack-surface rules are on, so the rules Ellis added were not removed' }")
    L.append('if ($left.Count -or $asrLeft.Count) {')
    L.append("  try { Set-ItemProperty -LiteralPath $K -Name Backup -Value (@{ s = $left; asr = $asrLeft } | ConvertTo-Json -Depth 6 -Compress) -Type String -ErrorAction Stop } "
             "catch { Write-Host \"   could not update the saved backup: $_\" }")
    L.append("  Write-Host 'Some settings could not be put back. They stay saved, so you can run Undo again.'")
    L.append('} else {')
    L.append('  Remove-Item -LiteralPath $K -Recurse -Force -ErrorAction SilentlyContinue')
    L.append("  $e = Get-Item -LiteralPath 'HKLM:\\SOFTWARE\\Ellis' -ErrorAction SilentlyContinue")
    L.append("  if ($e -and -not $e.SubKeyCount -and -not $e.ValueCount) { Remove-Item -LiteralPath 'HKLM:\\SOFTWARE\\Ellis' -Force -ErrorAction SilentlyContinue }")
    L.append('}')
    L += drop_legacy
    L.append("if ($bad.Count) { Write-Host ('Ignored saved values that are not valid settings: ' + ($bad -join ', ')) }")
    L.append("if ($kept.Count) { Write-Host ('Left on, because undoing this would switch a protection off: ' + ($kept -join ', ') + '. You can turn them off in Windows Security if you really need to.') }")
    L.append("if ($left.Count -or $asrLeft.Count) { Write-Host 'Undo did not finish.'; Stop-G 4 }")
    L.append("Write-Host 'Previous settings restored (SMBv1 and PowerShell 2.0 stay removed). Restart the PC to finish.'")
    return '\n'.join(L) + '\n'


def write_reading_copy(folder, name, script):
    """A copy of what Ellis ran, for anyone who wants to read it. Ellis never runs these files."""
    try:
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, name), 'w', encoding='utf-8-sig') as f:
            f.write(script)
    except OSError:
        pass


def harden_backup_exists(folder):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, HARDEN_KEY_WINREG, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            if winreg.QueryValueEx(k, 'Backup')[0]:
                return True
    except OSError:
        pass
    return False                    # the old file backup does not count: see _legacy_lines


def managed_pc():
    """'domain' or 'entra' if an organisation manages this PC (joined to a Windows domain or to Microsoft Entra ID),
    else ''. Its IT staff may set these settings themselves, so Ellis warns before changing them."""
    import ctypes
    from ctypes import wintypes
    try:
        net = ctypes.WinDLL('netapi32')
        name, status = wintypes.LPWSTR(), ctypes.c_int(0)
        if net.NetGetJoinInformation(None, ctypes.byref(name), ctypes.byref(status)) == 0:
            net.NetApiBufferFree(name)
            if status.value == 3:                       # NetSetupDomainName
                return 'domain'
    except (OSError, AttributeError):
        pass
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo', 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            if winreg.QueryInfoKey(k)[0]:
                return 'entra'
    except OSError:
        pass
    return ''


def run_harden_script(script):
    """Shows the admin prompt and runs the script in a visible PowerShell window that stays open.
    Returns {'ok': True} or {'ok': False, 'cancelled': bool, 'error': text}."""
    state, val = V.run_as_admin(script, visible=True, keep_open=True)
    if state == 'cancelled':
        return {'ok': False, 'cancelled': True, 'error': 'The administrator prompt was cancelled, so nothing changed.'}
    if state == 'error':
        return {'ok': False, 'error': f'Windows could not start PowerShell as administrator: {val}'}
    return {'ok': True}
