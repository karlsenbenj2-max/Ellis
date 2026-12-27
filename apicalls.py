# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What a script in Python, AutoIt, AutoHotkey, JavaScript or Lua does by itself, written as the command that would do the same.

coderules.py knows harmful changes of Windows as commands: "reg add ... /v DisableRealtimeMonitoring /d 1", "copy ... Startup". These
languages need no command for that, they have functions of their own (winreg.SetValueEx, RegWrite, FileCopy, shutil.copy). Here such
calls become commands, so that one set of rules is enough for all languages. Nothing is run; what cannot be worked out from the
text stays a name like %name."""
import bisect
import itertools
import re

MOST = 500                                              # calls looked at in one script
START_UP = r'%appdata%\Microsoft\Windows\Start Menu\Programs\Startup'
_KNOWN = {
    '@tempdir': '%temp%', '@appdatadir': '%appdata%', '@localappdatadir': '%localappdata%', '@appdatacommondir': '%programdata%', '@userprofiledir': '%userprofile%',
    '@startupdir': START_UP, '@startupcommondir': START_UP, '@systemdir': r'c:\windows\system32', '@windowsdir': r'c:\windows', '@scriptdir': '.', '@username': '%username%',
    '@mydocumentsdir': r'%userprofile%\Documents', '@desktopdir': r'%userprofile%\Desktop', '@scriptfullpath': '%~f0', '@autoitexe': '%~f0', '@comspec': 'cmd.exe',
    'a_temp': '%temp%', 'a_appdata': '%appdata%', 'a_appdatacommon': '%programdata%', 'a_startup': START_UP, 'a_startupcommon': START_UP, 'a_windir': r'c:\windows',
    'a_mydocuments': r'%userprofile%\Documents', 'a_desktop': r'%userprofile%\Desktop', 'a_scriptdir': '.', 'a_scriptfullpath': '%~f0', 'a_username': '%username%',
    'a_comspec': 'cmd.exe', '__file__': '%~f0', '__filename': '%~f0', 'sys.executable': '%~f0', 'sys.argv[0]': '%~f0', 'path(__file__)': '%~f0'}
_ROOTS = {'hkey_current_user': 'hkcu', 'hkey_local_machine': 'hklm', 'hkey_classes_root': 'hkcr', 'hkey_users': 'hku', 'hkey_current_config': 'hkcc'}

_QUICK = re.compile(r'regwrite|filecopy|setvalue|shutil\.(?:copy|move)|copyfile|start.?up', re.I)
_SETS = re.compile(r'^[ \t]{0,80}(?:(?:local|global|const|dim|static)[ \t]{1,5}){0,3}(\$?[a-z_]\w{0,60})[ \t]{0,20}:?=(?!=)[ \t]{0,20}([^\n]{1,400})', re.I | re.M)
_TOKEN = re.compile(
    r'''(?P<form>[rbfu]{0,2})(?P<text>"""[\s\S]{0,2000}?"""|"(?:\\.|[^"\\\n]){0,2000}"|'(?:\\.|[^'\\\n]){0,2000}')'''
    r'''|os\.(?:getenv\(|environ(?:\.get\(|\[))\s{0,5}["'](?P<env>\w{1,40})["'][^)\]\n]{0,80}[)\]]'''
    r'''|\bprocess\.env(?:\.|\[["'`])(?P<jsenv>\w{1,40})(?:["'`]\])?|(?P<place>\bos\.(?:homedir|tmpdir)\(\))'''
    r'''|(?P<self>process\.(?:execpath|argv\[[01]\])|\b__filename\b|sys\.argv\[0\]|\b__file__\b|sys\.executable|os\.path\.(?:abspath|realpath)\(\s{0,3}__file__\s{0,3}\))'''
    r'''|(?P<macro>@\w{1,40}|\ba_\w{1,40}\b)|(?P<name>(?<![\w.])\$?[a-z_]\w{0,60}\b(?!\s{0,3}[(.]))|(?P<number>(?<![\w.])(?:0x[0-9a-f]{1,8}|\d{1,10})\b)''', re.I)
_PLAIN = re.compile(_TOKEN.pattern.replace(r'"(?:\\.|[^"\\\n]){0,2000}"', r'"[^"\n]{0,2000}"').replace(r"'(?:\\.|[^'\\\n]){0,2000}'", r"'[^'\n]{0,2000}'"),
                    re.I)                               # AutoIt and AutoHotkey: a backslash means nothing there
_FIELD = re.compile(r'\{([a-z_]\w{0,60})[^{}\n]{0,60}\}', re.I)
_OLD_NAME = re.compile(r'%(\w{1,60})%')

_OPENS = re.compile(r'\b(?:create|open)key(?:ex)?\s{0,3}(?=\()', re.I)
_PY_SETS = re.compile(r'\bsetvalue(ex)?\s{0,3}(?=\()', re.I)
_PY_COPIES = re.compile(r'\b(?:shutil\.(?:copy(?:2|file)?|move)|(?:win32(?:file|api)|kernel32)\.copyfile\w{0,2}|copyfile2?)\s{0,3}(?=\()', re.I)
_AU_CALLS = re.compile(r'\b(regwrite|filecopy|filewrite|inetget)\s{0,3}(?=\()', re.I)
# files written or fetched: only where they go counts, and only the start-up folder {call: which argument is the place}
_PY_WRITES = re.compile(r'\b(?:(open)|(?:urllib\.request\.)?(urlretrieve))\s{0,3}(?=\()', re.I)
_JS_WRITES = re.compile(r'\.(copyfile|writefile|appendfile|rename|createwritestream)(?:sync)?\s{0,3}(?=\()', re.I)
_LUA_WRITES = re.compile(r'\bio\.open\s{0,3}(?=\()', re.I)
_IN_START_UP = re.compile(r'start menu\\programs\\startup\\', re.I)
_AHK_CALLS = re.compile(r'^[ \t{}]{0,40}(?:\w{1,40}[ \t]{0,5}:=[ \t]{0,5})?(regwrite|filecopy|fileappend|urldownloadtofile|download)\b[ \t]{0,5}(,|(?=\()|(?=[^\s=:]))([^\n]{0,2000})', re.I | re.M)
_REMOVABLE = re.compile(r'''\bdrive_removable\b|\bgetdrivetype\w?\([^\n]{0,80}==\s{0,3}2\b|\bdriveget(?:drive|list)?\b[^\n]{0,40}\bremovable\b|["']removable["']''', re.I)


def _call(text, i, python=False):
    """The arguments of a call whose bracket opens at i, as they are written. [] when it does not end soon. Only in Python a backslash
    can stand in front of a quote."""
    out, depth, start, quote, end, escapes = [], 0, i + 1, '', min(len(text), i + 4000), False
    k = i
    while k < end:
        c = text[k]
        if quote:
            if c == '\\' and escapes:
                k += 1
            elif c == quote or c == '\n':
                quote = ''
        elif c in '"\'':
            quote, escapes = c, python
        elif c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
            if not depth:
                return [x.strip() for x in out + [text[start:k]]]
        elif c == ',' and depth == 1:
            out.append(text[start:k])
            start = k + 1
        k += 1
    return []


class _Reader:
    """Works out what an expression says, as far as the text itself gives the parts."""
    def __init__(self, text, python):
        self.python, self.names, self.known = python, {}, {}
        for m in itertools.islice(_SETS.finditer(text), 5000):
            self.names.setdefault(m[1].lower(), m[2])

    def name(self, x, deep):
        x = x.lower()
        if x in self.names and deep < 3:
            if (x, deep) not in self.known:                         # (worked out once: names can stand for each other many times over)
                self.known[x, deep] = self.say(self.names[x], deep + 1)
            return self.known[x, deep]
        return '%' + x.lstrip('$')[:20]

    def say(self, x, deep=0):
        out, x = [], x[:2000]
        for m in itertools.islice((_TOKEN if self.python else _PLAIN).finditer(x), 40):
            if m['text'] is not None:
                q = 3 if m['text'].startswith('"""') else 1
                t, form = m['text'][q:-q], m['form'].lower()
                if self.python:
                    t = t if 'r' in form else t.replace('\\\\', '\\')
                    if 'f' in form:
                        t = _FIELD.sub(lambda f: self.name(f[1], deep), t)
                    if t[:2] in ('~', '~/', '~\\'):
                        t = '%userprofile%' + t[1:]
                out.append(t)
            elif m['env']:
                out.append('%' + m['env'] + '%')
            elif m['jsenv']:
                out.append('%' + m['jsenv'] + '%')
            elif m['place']:
                out.append('%temp%' if 'tmp' in m['place'].lower() else '%userprofile%')
            elif m['self']:
                out.append('%~f0')
            elif m['macro']:
                out.append(_KNOWN.get(m['macro'].lower(), '%x'))
            elif m['number']:
                out.append(m['number'] if not re.search(r'\[\s*$', x[:m.start()]) else '')       # (not the 0 of list[0])
            elif m['name'].lower() not in ('none', 'str', 'and', 'or', 'if', 'else', 'r', 'f'):
                out.append(self.name(m['name'], deep))
        return ('\\' if 'join(' in x or re.search(r'["\')\w]\s{0,3}/\s{0,3}["\']', x) else '').join(t for t in out if t)[:2000]

    def old(self, x):
        """AutoHotkey's older way to write: text as it stands, with %names% in it."""
        x = x.strip()
        return _OLD_NAME.sub(lambda m: _KNOWN.get(m[1].lower()) or ('%d' if m[1].lower().startswith('a_') else self.name(m[1], 0)), x).strip('"')


def _key(x):
    root, _, rest = x.strip('\\').partition('\\')
    root = re.sub(r'(?:32|64)$', '', root.lower())
    return _ROOTS.get(root, root) + '\\' + rest


def _reg(key, name, value):
    return f'reg add "{key}" ' + (f'/v {name}' if name else '/ve') + f' /d {value}'


def _python(text, say):
    opens = []
    for m in itertools.islice(_OPENS.finditer(text), MOST):
        a = _call(text, m.end(), True)
        if len(a) > 1:
            root = re.search(r'hkey_\w+', a[0], re.I) or re.search(r'hkey_\w+', say.names.get(a[0].lower(), ''), re.I)
            opens.append((m.start(), _key((root[0] if root else 'hkey') + '\\' + say.say(a[1]))))
    at = [x[0] for x in opens]
    for m in itertools.islice(_PY_SETS.finditer(text), MOST):
        a = _call(text, m.end(), True)
        if m[1] and len(a) >= 5:
            i = bisect.bisect_left(at, m.start()) - 1               # the key that was opened last before this
            if i >= 0:
                yield m.start(), _reg(opens[i][1], say.say(a[1]), say.say(a[4]))
        elif not m[1] and len(a) >= 4 and (root := re.search(r'hkey_\w+', a[0], re.I)):
            yield m.start(), _reg(_key(root[0] + '\\' + say.say(a[1])), '', say.say(a[3]))
    for m in itertools.islice(_PY_COPIES.finditer(text), MOST):
        a = _call(text, m.end(), True)
        if len(a) >= 2:
            yield m.start(), f'copy "{say.say(a[0])}" "{say.say(a[1])}"'
    for m in itertools.islice(_PY_WRITES.finditer(text), MOST):
        a = _call(text, m.end(), True)
        if len(a) >= 2 and (m[2] or re.match(r'''(?:mode\s{0,3}=\s{0,3})?["'][wax]''', a[1])):
            yield from _written(m, say.say(a[1 if m[2] else 0]))


def _written(m, place):
    """A file that is written: worth a line only in the folder whose programs Windows starts."""
    place = place.replace('/', '\\')
    if _IN_START_UP.search(place):
        yield m.start(), f'copy "%x" "{place}"'


def _javascript(text, say):
    for m in itertools.islice(_JS_WRITES.finditer(text), MOST):
        a = _call(text, m.end(), True)
        two = m[1].lower() in ('copyfile', 'rename')
        if len(a) > two:
            yield from _written(m, say.say(a[1 if two else 0]))


def _lua(text, say):
    for m in itertools.islice(_LUA_WRITES.finditer(text), MOST):
        a = _call(text, m.end(), True)
        if len(a) >= 2 and re.match(r'''["'][wa]''', a[1]):
            yield from _written(m, say.say(a[0]))


def _autoit(text, say):
    for m in itertools.islice(_AU_CALLS.finditer(text), MOST):
        a = _call(text, m.end())
        if m[1].lower() == 'regwrite' and len(a) >= 4:
            yield m.start(), _reg(_key(say.say(a[0])), say.say(a[1]), say.say(a[3]))
        elif m[1].lower() == 'filecopy' and len(a) >= 2:
            yield m.start(), f'copy "{say.say(a[0])}" "{say.say(a[1])}"'
        elif m[1].lower() in ('filewrite', 'inetget') and len(a) >= 2:
            yield from _written(m, say.say(a[m[1].lower() == 'inetget']))


def _autohotkey(text, say):
    for m in itertools.islice(_AHK_CALLS.finditer(text), MOST):
        rest = re.split(r'\s;', m[3])[0]
        a = _call(rest, 0) if rest.startswith('(') else [x.strip() for x in rest.split(',')]
        old = m[2] == ',' or a and a[0].lower().startswith('reg_')
        read = say.old if old else say.say
        if m[1].lower() == 'filecopy':
            if len(a) >= 2:
                yield m.start(), f'copy "{read(a[0])}" "{read(a[1])}"'
        elif m[1].lower() != 'regwrite':                            # text or address, place
            if len(a) >= 2:
                yield from _written(m, read(a[1]))
        elif old:                                                   # type, root key with or without the rest of it, name, value
            a = a[1:]
            if len(a) >= 3 and '\\' not in a[0]:
                a[:2] = [a[0] + '\\' + a[1]]
            if len(a) >= 3:
                yield m.start(), _reg(_key(read(a[0])), read(a[1]), read(','.join(a[2:])))
        elif len(a) >= 3:                                           # value, type, key, name
            yield m.start(), _reg(_key(read(a[2])), read(a[3]) if len(a) > 3 else '', read(a[0]))


def commands(ext, text):
    """The commands that would do the same as the calls in this script."""
    text = text[:4_000_000]
    if not _QUICK.search(text):
        return []
    say = _Reader(text, ext not in ('au3', 'ahk'))
    calls = {'py': _python, 'pyw': _python, 'au3': _autoit, 'ahk': _autohotkey, 'lua': _lua}.get(ext, _javascript)(text, say)
    usb, out = [m.start() for m in itertools.islice(_REMOVABLE.finditer(text), MOST)], []
    for at, line in sorted(calls):
        line = line.replace('\n', ' ')
        if line.startswith('copy "%~f0"') and any(at - 3000 < x < at for x in usb):
            line = 'drivetype = removable; ' + line
        out.append(line)
    return out
