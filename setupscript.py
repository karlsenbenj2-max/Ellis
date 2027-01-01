# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads the scripts that installers are built from (Inno Setup, NSIS, WiX): what the finished installer would start, fetch and write into the registry.

Each of these has its own language. What it does is said here as the commands that do the same, for which there are rules already."""
import html
import itertools
import re

import regfile

KINDS = {'iss', 'isl', 'nsi', 'nsh', 'nsis', 'wxs', 'wxi'}
MOST = 4 * 2 ** 20
STEPS = 5000
BARE = 'builds an installer that fetches a program from a bare address on the internet and starts it'
_ROOTS = {'hklm': 'HKLM', 'hkcu': 'HKCU', 'hkcr': 'HKCR', 'hku': 'HKU', 'hka': 'HKCU', 'shctx': 'HKCU', 'hkmu': 'HKCU', 'hkey_local_machine': 'HKLM',
          'hkey_current_user': 'HKCU', 'hkey_classes_root': 'HKCR', 'hkey_users': 'HKU'}
# The folders, as Windows names them. Two that only an administrator can write to are written out, so that they are not taken for open ones.
_ISS = {'tmp': '%TEMP%', 'app': r'C:\Program Files\App', 'userappdata': '%APPDATA%', 'localappdata': '%LOCALAPPDATA%', 'commonappdata': r'C:\ProgramData', 'cmd': 'cmd.exe',
        'win': r'C:\Windows', 'sys': r'C:\Windows\System32', 'syswow64': r'C:\Windows\SysWOW64', 'sysnative': r'C:\Windows\System32', 'commondocs': r'C:\Users\Public\Documents'}
_NSI = {'TEMP': '%TEMP%', 'PLUGINSDIR': r'%TEMP%\ns', 'APPDATA': '%APPDATA%', 'LOCALAPPDATA': '%LOCALAPPDATA%', 'INSTDIR': r'C:\Program Files\App', 'WINDIR': r'C:\Windows',
        'SYSDIR': r'C:\Windows\System32', 'PROGRAMFILES': r'C:\Program Files', 'PROGRAMFILES32': r'C:\Program Files', 'PROGRAMFILES64': r'C:\Program Files', 'COMMONPROGRAMDATA': r'C:\ProgramData'}
_ISS_PART = re.compile(r'(\w{2,30})[ \t]{0,20}:[ \t]{0,20}(?:"((?:[^"\r\n]|""){0,20000})"|([^;"\r\n]{0,2000}))')
_ISS_TEXT = r"'((?:[^'\r\n]|''){0,20000})'"
_ISS_CALL = re.compile(r"\b(shell~~exec|ex~~ec|execasoriginaluser|shellexecasoriginaluser|execandcaptureoutput|download~~temporaryfile|idpadd~~file|regwrite\w{5,20})[ \t]{0,9}\("
                       .replace('~~', ''), re.I)
_ISS_STOP = re.compile(r"'[^'\r\n]{0,20000}'|[();]")
# ($\ and a letter belong together: if each could also be read as a $ by itself, a line of 60 letters would take years)
_NSI_WORD = re.compile(r'"((?:[^"$\r\n]|\$\\.|\$(?!\\.)){0,20000})"|\'((?:[^\'$\r\n]|\$\\.|\$(?!\\.)){0,20000})\'|`((?:[^`$\r\n]|\$\\.|\$(?!\\.)){0,20000})`|([^\s"\'`]{1,2000})')
_RUN = re.compile(r'\\currentversion\\run(?:once)?$', re.I)
_PROGRAM = re.compile(r'"?[^"]{0,300}\\(?!powershell|pwsh|cmd|mshta|[wc]script|rundll32|regsvr32)[^"\\]{1,100}\.exe\b', re.I)
_IP = re.compile(r'https?://(?:[^/@\s]{1,100}@)?(\d{1,3}(?:\.\d{1,3}){3})(?=[:/])', re.I)


def _iss_plain(s):
    s = re.sub(r'\{(\w{2,20})\}', lambda m: _ISS.get(m[1].lower(), r'C:\Program Files' if m[1].lower()[-2:] in ('pf', '32', '64') else m[0]), s)
    return s.replace('{{', '{')


def _nsi_plain(s):
    s = re.sub(r'\$\\(.)', lambda m: {'n': ' ', 'r': ' ', 't': ' '}.get(m[1], m[1]), s)
    return re.sub(r'\$(?:\{(\w{1,40})\}|(\w{1,40}))', lambda m: _NSI.get((m[1] or m[2]).upper(), m[0]), s)


def _inside(text, at):
    """What stands between the brackets that were opened before `at` (brackets inside quotes do not count)."""
    depth, end = 1, min(len(text), at + 4000)
    for m in _ISS_STOP.finditer(text, at, end):
        depth += {'(': 1, ')': -1}.get(m[0], 0)
        if not depth or m[0] == ';':
            return text[at:m.start()]
    return ''


def _without(text, start, stop):
    """The text without its remarks."""
    out, at = [], 0
    while (a := text.find(start, at)) >= 0 and (b := text.find(stop, a + 2)) >= 0:
        out.append(text[at:a])
        at = b + len(stop)
    return ' '.join(out + [text[at:]])


def _line(*parts):
    return ' '.join(x.strip() for x in parts if x.strip()).replace('\n', ' ')


def _write(out, root, key, name, data, number=False):
    root = _ROOTS.get(re.sub(r'(?:32|64)$', '', root.strip().lower()))
    if root:
        out.append((root + '\\' + key.strip('\\'), name, 'REG_DWORD' if number else 'REG_SZ', _number(data) if number else data))


def _number(s):
    s = s.strip().lower().replace('$', '0x')
    try:
        return str(int(s, 16 if s[:2] == '0x' else 10))
    except ValueError:
        return s[:40]


def _inno(text):
    keys, runs, gets = [], [], []
    text = re.sub(r'(?<=[\s"])\\[ \t]{0,20}\r?\n[ \t]{0,200}', ' ', text)
    part = ''
    for line in text.splitlines():
        line = line.strip()
        if m := re.match(r'\[(\w{2,30})\]', line):
            part = m[1].lower()
        elif part in ('run', 'uninstallrun', 'registry') and line[:1] not in (';', '#', ''):
            p = {k.lower(): _iss_plain(a.replace('""', '"') if a else b.strip()) for k, a, b in _ISS_PART.findall(line)}
            if part == 'registry':
                if p.get('valuetype', 'none').lower() != 'none':
                    _write(keys, p.get('root', ''), p.get('subkey', ''), p.get('valuename', ''), p.get('valuedata', ''), p.get('valuetype', '').lower() in ('dword', 'qword'))
            elif p.get('filename'):
                runs.append(_line(p['filename'], p.get('parameters', '')))
        if len(keys) + len(runs) > STEPS:
            break
    for m in itertools.islice(_ISS_CALL.finditer(text), STEPS):
        args = _inside(text, m.end())
        what, said = m[1].lower(), [_iss_plain(x.replace("''", "'")) for x in re.findall(_ISS_TEXT, args)]
        if what.startswith('regwrite'):
            root = re.match(r'\s{0,20}(\w{2,40})', args)
            if len(said) > 1 and root:
                number = re.search(r',\s{0,20}(\$?[0-9a-f]{1,10})\s{0,20}$', args, re.I) if 'dword' in what else None
                _write(keys, root[1], said[0], said[1], number[1] if number else said[2] if len(said) > 2 else '', bool(number))
        elif what.startswith(('download', 'idp')):
            gets += said[:2]
        elif said:
            runs.append(_line(*(said[1:] if what.startswith('shell') and said[0].lower() in ('', 'open', 'runas') else said)))
        if len(runs) + len(keys) > 2 * STEPS:
            break
    return keys, runs, gets


def _nsis(text):
    keys, runs, gets = [], [], []
    text = re.sub(r'\\[ \t]{0,20}\r?\n[ \t]{0,200}', ' ', text)
    text = _without(text, '/*', '*/')
    for line in text.splitlines():
        m = re.match(r'\s{0,200}(exec|execwait|execshell|execshellwait|writeregstr|writeregexpandstr|writeregdword|nsexec::\w{4,20}|execdos::\w{4,20}|stdutils::execshell\w{2,20}|uac::\w{4,30}|'
                     r'inetc::\w{3,8}|nsisdl::\w{5,20}|inetload::\w{4,8}|nscurl::\w{3,8}|nsisdownload::\w{4,8})\s(.{1,30000})', line, re.I)
        if not m:
            continue
        what, said = m[1].lower(), [_nsi_plain(a or b or c or d) for a, b, c, d in _NSI_WORD.findall(m[2])]
        if what.startswith('writereg'):
            said = [x for x in said if not x.lower().startswith('/noreg')]
            if len(said) > 3:
                _write(keys, *said[:4], number='dword' in what)
        elif what.startswith(('inetc', 'nsisdl', 'inetload', 'nscurl', 'nsisdownload')):
            gets += [x for x in said if '://' in x]
        elif what.startswith('execshell'):
            said = [x for x in said if not x.lower().startswith('/invokeidlist')]
            runs.append(_line(*[x for x in said[1:] if not x.upper().startswith('SW_')]))
        else:
            runs.append(_line(*[x for x in said if not re.match(r'/(?:oem|timeout|toggle|detailed|bringtofront)', x, re.I)]))
        if len(runs) + len(keys) > STEPS:
            break
    return keys, runs, gets


def _wix(text):
    keys, runs, outer = [], [], {}
    attr = lambda tag: {k.lower(): html.unescape(a or b) for k, a, b in re.findall(r'\b(\w{1,40})\s{0,9}=\s{0,9}(?:"([^"<]{0,20000})"|\'([^\'<]{0,20000})\')', tag)}
    for m in re.finditer(r'<(?:\w{1,10}:)?(registrykey|registryvalue|registry|customaction|setproperty|property)\b((?:[^<>"\']|"[^"<]{0,20000}"|\'[^\'<]{0,20000}\'){0,2000})>|</(?:\w{1,10}:)?registrykey', text, re.I):
        what = (m[1] or '').lower()
        p = attr(m[2] or '')
        if not what:
            outer = {}
        elif what == 'registrykey':
            outer = {} if m[2].rstrip().endswith('/') else p
        elif what.startswith('registry'):
            key = '\\'.join(x for x in (outer.get('key', ''), p.get('key', '')) if x)
            _write(keys, p.get('root') or outer.get('root', ''), key, p.get('name', ''), p.get('value', ''), p.get('type', '').lower() in ('integer', 'dword'))
        elif p.get('execommand'):
            runs.append(p['execommand'])
        elif re.search(r'\.exe\b|\bcmd\b|shell\b', p.get('value', ''), re.I):
            runs.append(p['value'])
        if len(runs) + len(keys) > STEPS:
            break
    return [(k, n, t, re.sub(r'\[(?:#|!)?\w{1,70}\]', r'C:\\Program Files\\App\\', d)) for k, n, t, d in keys], runs, []


def read(ext, text):
    """(entries for the registry, what is started, what is fetched)"""
    text = text[:MOST]
    return _wix(text) if ext in ('wxs', 'wxi') else _inno(text) if ext in ('iss', 'isl') else _nsis(text)


def lines(ext, text):
    """(what the finished installer does as commands, [(points, reason)] of its own)"""
    return steps(*read(ext, text))


def steps(keys, runs, gets=()):
    """The same for what was read already."""
    # (An installer for one user puts its program into that user's own folder and has it start from there: ordinary.)
    keys = [x for x in regfile.unusual(keys) if not (_RUN.search(x[0]) and _PROGRAM.match(x[3]))]
    found = []
    # A bare address on the internet: no maker of a program hands it out from there. (Anything fetched from a name is ordinary for an installer.)
    if runs and any(_outside(x) for x in gets):
        found.append((45, BARE))
    return regfile.commands(keys) + runs, found + regfile.signs(keys)


def _outside(address):
    import coderules
    m = _IP.match(address.strip())
    return bool(m and re.fullmatch(coderules.PUBLIC_IP, m[1]))


def unseen(found):
    """Is one of these a shell that is started without a window?"""
    return any(re.search(r'\b(?:power' r'shell|pwsh)\b[^\n]{0,400}?\s-w[a-z]{0,20}\s{1,5}["\']?h', x, re.I) for x in found)
