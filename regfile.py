# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads registry files (.reg): what they would write, entry by entry.

A double click and two times "Yes" write a whole file into the registry. Its values may stand there as plain text, as numbers, or cut into lines, so
it is taken apart first. Each entry is then said as the command that does the same ("reg add ..."), for which there are rules already."""
import re

MOST = 4 * 2 ** 20
ENTRIES = 500_000
SAID = 4 * 2 ** 20              # letters of commands() that are rated of one file
AROUND = 'gets around the administrator prompt'
_KEY = re.compile(r'^[ \t]{0,40}\[(-?)([^\r\n]{4,1000})\](?:[ \t]{0,40}|[ \t;][^\]\r\n]{0,500})$')      # (what follows the last bracket does not count)
_VALUE = re.compile(r'^[ \t]{0,40}(@|"(?:[^"\\]|\\.){0,16383}")[ \t]{0,10}=[ \t]{0,10}(.*)$', re.S)
_NUMBERS = re.compile(r'[ \t]{0,40}(?:@|"(?:[^"\\]|\\.){0,16383}")[ \t]{0,10}=[ \t]{0,10}hex[(:]', re.I)
_HEX = re.compile(r'hex(?:\(([0-9a-f]{1,8})\))?:([0-9a-f,\s]*)', re.I)
_ROOTS = {'hkey_local_machine': 'HKLM', 'hkey_current_user': 'HKCU', 'hkey_classes_root': 'HKCR', 'hkey_users': 'HKU', 'hkey_current_config': 'HKCC'}
_KINDS = {1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD', 7: 'REG_MULTI_SZ', 11: 'REG_QWORD'}


def _plain(s):
    return re.sub(r'\\(.)', r'\1', s)


def _data(raw):
    """(kind, data) of what stands behind the equals sign; None when it takes a value away or cannot be read."""
    raw = raw.strip()
    if raw[:1] == '"':
        m = re.match(r'"((?:[^"\\]|\\.){0,60000})"', raw)
        return ('REG_SZ', _plain(m[1])) if m else None
    if raw[:6].lower() == 'dword:':
        m = re.match(r'[0-9a-f]{1,8}', raw[6:].strip(), re.I)
        return ('REG_DWORD', str(int(m[0], 16))) if m else None
    m = _HEX.match(raw)
    if not m:
        return None
    kind = int(m[1], 16) if m[1] else 3
    b = bytes(int(x, 16) for x in re.findall(r'[0-9a-fA-F]{1,2}', m[2][:400_000]))
    if kind in (1, 2, 7):
        # (files of the old form, REGEDIT4, have one byte for each letter)
        text = b.decode('utf-16-le' if b[1::2].count(0) * 2 >= len(b[1::2]) or not b.count(0) else 'latin1', 'replace')
        return _KINDS[kind], text.rstrip('\0').replace('\0', r'\0')
    if kind in (4, 11):
        return _KINDS[kind], str(int.from_bytes(b[:8], 'little'))
    return _KINDS.get(kind, 'REG_BINARY'), b[:64].hex()


def _lines(text):
    """The lines, with numbers that were cut into several lines put together. Remarks and empty lines may stand between those."""
    cut = []
    for line in text.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        if cut:
            x = line.partition(';')[0].strip(' \t')
            if not x:
                continue
            if x[0] not in '["@':
                cut.append(x.rstrip('\\'))
                if x[-1] != '\\':
                    yield ''.join(cut)
                    cut = []
                continue
            yield ''.join(cut)                              # (something new begins: the last numbers are missing)
            cut = []
        if '\\' in line[-1:] + line[-540:].partition(';')[0].rstrip(' \t')[-1:] and _NUMBERS.match(line):
            cut = [line.rpartition('\\')[0]]
        else:
            yield line
    if cut:
        yield ''.join(cut)


def entries(text):
    """[(key, name, kind, data)] of what the file writes. The name is '' for the standard value of a key."""
    out, key = [], ''
    for line in _lines(text[:MOST].lstrip('\ufeff')):
        if m := _KEY.match(line):
            root, _, rest = m[2].partition('\\')
            key = '' if m[1] else _ROOTS.get(root.strip().lower(), '') and _ROOTS[root.strip().lower()] + '\\' + rest.strip()
        elif key and (m := _VALUE.match(line)):
            got = _data(m[2])
            if got:
                out.append((key, '' if m[1] == '@' else _plain(m[1][1:-1]), *got))
                if len(out) >= ENTRIES:
                    break
    return out


# What Windows itself has there. Files that repair a PC write just this back.
_DEFAULTS = {('\\currentversion\\winlogon', 'shell'): r'explorer\.exe', ('\\currentversion\\winlogon', 'userinit'): r'(?:c:\\windows|%systemroot%)\\system32\\userinit\.exe,?',
             ('\\session manager\\environment', 'windir'): r'%systemroot%|c:\\windows', ('file\\shell\\open\\command', ''): r'"%1" %\*'}
_FOREIGN = re.compile(r'://|scrobj|\.(?:dll|exe|ocx|sct)\b')
_SYSTEM = re.compile(r'@?"?(?:%systemroot%|%windir%|c:\\windows)\\sys(?:tem32|wow64)\\(?!scrobj)[\w.-]{1,80}"?(?:,-?\d{1,6})?')
_PARTS = re.compile(r'^(?:hklm\\software\\|hkcr\\)(?:wow6432node\\)?(?:classes\\)?(?:wow6432node\\)?(?:appid|clsid|interface|typelib)\\\{|\\uac\\comautoapprovallist$')


def unusual(found):
    """Those that do not just say what Windows itself says, or name one of its parts."""
    out = []
    for one in found:
        key, name, data = one[0].lower(), one[1].lower(), one[3].lower().strip()
        usual = next((rx for (k, n), rx in _DEFAULTS.items() if n == name and key.endswith(k)), None)
        if usual and re.fullmatch(usual, data) or key.startswith('hk') and _PARTS.search(key) and (_SYSTEM.fullmatch(data) or not _FOREIGN.search(data)):
            continue
        out.append(one)
    return out


def touches(found):
    """Does it change what guards Windows or what it starts when one signs in? Not when it only switches a guard on again."""
    for key, name, _, data in found:
        key, name = key.lower(), name.lower()
        if (key.endswith('\\currentversion\\winlogon') and name in ('shell', 'userinit', 'taskman', 'system') or '\\winlogon\\notify' in key
                or '\\image file exec' 'ution options\\' in key and name in ('debug' 'ger', 'globalflag', 'verifierdlls')
                or '\\silentprocessexit\\' in key and name == 'monitorprocess' or key.endswith('\\currentversion\\windows') and name == 'appinit_dlls' and data.strip()
                or '\\microsoft\\windows def' 'ender\\' in key + '\\' and ('\\exclusions\\' in key or name.startswith('disable') and data != '0'
                                                                     or name in ('spynetreporting', 'tamperprotection', 'puaprotection', 'mpenablepus') and data in ('0', '4'))):
            return True
    return False


def commands(found):
    """The same as commands."""
    out = []
    for key, name, kind, data in found:
        value = '/ve' if not name else '/v "%s"' % name if re.search(r'\W', name) else '/v ' + name
        said = data if re.fullmatch(r'[\w.:\\/-]{1,200}', data) else '"' + data.replace('"', '\\"').replace('\n', ' ') + '"'
        out.append('reg add "%s" %s /t %s /d %s /f' % (key, value, kind, said[:20_000]))
    return out


def most_telling(found):
    """(The entries whose commands fit into SAID, are those all?). Numbers and the shortest texts are left out first."""
    size = sum(len(x[0]) + len(x[1]) + min(len(x[3]), 20_000) + 40 for x in found)
    if size <= SAID:
        return found, True
    out, left = [], SAID
    for x in sorted(found, key=lambda x: (x[2] in ('REG_DWORD', 'REG_QWORD', 'REG_BINARY'), -len(x[3]))):
        left -= len(x[0]) + len(x[1]) + min(len(x[3]), 20_000) + 40
        if left < 0:
            break
        out.append(x)
    return out, False


_KNOWN = frozenset('kerberos msv1_0 schannel wdigest tspkg pku2u cloudap livessp negoexts scecli rassfm'.split())


def signs(found):
    """[(points, reason)] for what only a registry file is rated for. In a script the same is ordinary enough, or has rules of its own."""
    import engine as E
    out = {}
    for key, name, _, data in found:
        key, name = key.lower(), name.lower()
        if key.endswith('\\control\\lsa') and name in ('notification packages', 'security packages', 'authentication packages'):
            if any(x.strip(' "').lower() not in _KNOWN for x in data.split(r'\0') if x.strip(' "')):
                out['adds a library to the sign-in of Windows, which gets to see the passwords'] = 35
        elif name == 'autoconfigurl' and E.far_address(data):
            out['lets a list on the internet decide where your internet traffic goes'] = 25
        elif name == 'blob' and re.search(r'\\systemcertificates\\(?:auth)?root\\certificates\\', key):
            out['makes Windows trust a certificate that comes with this file'] = 25
    return [(n, why) for why, n in out.items()]
