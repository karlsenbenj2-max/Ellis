# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What code in Python, AutoIt, AutoHotkey, JavaScript, Lua or C# does by itself, written as the command that would do the same.

coderules.py knows harmful changes of Windows as commands: "reg add ... /v DisableRealtimeMonitoring /d 1", "copy ... Startup". These
languages need no command for that, they have functions of their own (winreg.SetValueEx, RegWrite, FileCopy, shutil.copy). Here such
calls become commands, so that one set of rules is enough for all languages. Nothing is run; what cannot be worked out from the
text stays a name like %name."""
import bisect
import itertools
import re

_WMI = ('__filterto' + 'consumerbinding', re.compile(r'\b(commandline|activescript)event' + r'consumer\b'), re.compile(r'\.put_?\s?\(|\.put_\b|\bspawn' + r'instance_\b|\.create' + r'instance\('))
MOST = 5000                                             # calls looked at in one script
START_UP = r'%appdata%\Microsoft\Windows\Start Menu\Programs\Startup'
_KNOWN = {
    '@tempdir': '%temp%', '@appdatadir': '%appdata%', '@localappdatadir': '%localappdata%', '@appdatacommondir': '%programdata%', '@userprofiledir': '%userprofile%',
    '@startupdir': START_UP, '@startupcommondir': START_UP, '@systemdir': r'c:\windows\system32', '@windowsdir': r'c:\windows', '@scriptdir': '.', '@username': '%username%',
    '@mydocumentsdir': r'%userprofile%\Documents', '@desktopdir': r'%userprofile%\Desktop', '@scriptfullpath': '%~f0', '@autoitexe': '%~f0', '@comspec': 'cmd.exe',
    'a_temp': '%temp%', 'a_appdata': '%appdata%', 'a_appdatacommon': '%programdata%', 'a_startup': START_UP, 'a_startupcommon': START_UP, 'a_windir': r'c:\windows',
    'a_mydocuments': r'%userprofile%\Documents', 'a_desktop': r'%userprofile%\Desktop', 'a_scriptdir': '.', 'a_scriptfullpath': '%~f0', 'a_username': '%username%',
    'a_comspec': 'cmd.exe', '__file__': '%~f0', '__filename': '%~f0', 'sys.executable': '%~f0', 'sys.argv[0]': '%~f0', 'path(__file__)': '%~f0'}
_ROOTS = {'hkey_current_user': 'hkcu', 'hkey_local_machine': 'hklm', 'hkey_classes_root': 'hkcr', 'hkey_users': 'hku', 'hkey_current_config': 'hkcc'}

_WORDS = ('regwrite', 'filecopy', 'setvalue', 'putvalue', 'winreg', 'shutil.copy', 'shutil.move', 'copyfile', 'startup', 'createshortcut', 'hosts', 'arg[0]',
          'file.copy', 'file.move', 'servicecontroller', _WMI[0])
_SETS = re.compile(r'^[ \t]{0,80}(?:(?:local|global|const|let|var|dim|static|public|private|internal|readonly|string)[ \t]{1,5}){0,3}(\$?[a-z_]\w{0,60})[ \t]{0,20}:?=(?!=)[ \t]{0,20}([^\n]{1,400})', re.I | re.M)
_TOKEN = re.compile(
    r'''(?P<form>[rbfu]{0,2})(?P<text>"""[\s\S]{0,2000}?"""|"(?:\\.|[^"\\\n]){0,2000}"|'(?:\\.|[^'\\\n]){0,2000}')'''
    r'''|os\.(?:getenv\(|environ(?:\.get\(|\[))\s{0,5}["'](?P<env>\w{1,40})["'][^)\]\n]{0,80}[)\]]'''
    r'''|\bprocess\.env(?:\.|\[["'`])(?P<jsenv>\w{1,40})(?:["'`]\])?|(?P<place>\bos\.(?:homedir|tmpdir)\(\)|\bpath\.gettemppath\(\))'''
    r'''|\bgetfolderpath\(\s{0,5}(?:[\w.]{1,40}\.)?specialfolder\.(?P<folder>\w{1,30})\s{0,5}\)|\bgetenvironmentvariable\(\s{0,5}["'](?P<csenv>\w{1,40})["']\s{0,5}\)'''
    r'''|(?P<self>\bassembly\.get(?:executing|entry)assembly\(\)\.(?:location|codebase)|\bapplication\.executablepath|\bmainmodule\.filename|process\.(?:execpath|argv\[[01]\])|\b__filename\b|(?<![\w.])arg\[0\]|sys\.argv\[0\]|\b__file__\b|sys\.executable|os\.path\.(?:abspath|realpath)\(\s{0,3}__file__\s{0,3}\))'''
    r'''|(?P<macro>@\w{1,40}|\ba_\w{1,40}\b)|(?P<name>(?<![\w.])\$?[a-z_]\w{0,60}\b(?!\s{0,3}(?:\(|\.(?!\.))))|(?P<number>(?<![\w.])(?:0x[0-9a-f]{1,8}|\d{1,10})\b)''', re.I)
_PLAIN = re.compile(_TOKEN.pattern.replace(r'"(?:\\.|[^"\\\n]){0,2000}"', r'"[^"\n]{0,2000}"').replace(r"'(?:\\.|[^'\\\n]){0,2000}'", r"'[^'\n]{0,2000}'"),
                    re.I)                               # AutoIt and AutoHotkey: a backslash means nothing there
_FIELD = re.compile(r'\{([a-z_]\w{0,60})[^{}\n]{0,60}\}', re.I)
_OLD_NAME = re.compile(r'%(\w{1,60})%')

_OPENS = re.compile(r'\b(?:create|open)key(?:ex)?\s{0,3}(?=\()', re.I)
_PY_SETS = re.compile(r'\bsetvalue(ex)?\s{0,3}(?=\()', re.I)
_PY_SAVES = re.compile(r'\bsave' + r'key(?:ex)?\s{0,3}(?=\()', re.I)
_PY_COPIES = re.compile(r'\b(?:shutil\.(?:copy(?:2|file)?|move)|(?:win32(?:file|api)|kernel32)\.copyfile\w{0,2}|copyfile2?)\s{0,3}(?=\()', re.I)
_AU_CALLS = re.compile(r'\b(regwrite|filecopy|filewrite|inetget)\s{0,3}(?=\()', re.I)
# files written or fetched: only where they go counts, and only the start-up folder {call: which argument is the place}
_PY_WRITES = re.compile(r'\b(?:(open)|(?:urllib\.request\.)?(urlretrieve))\s{0,3}(?=\()', re.I)
_JS_WRITES = re.compile(r'\.(copyfile|writefile|appendfile|rename|createwritestream)(?:sync)?\s{0,3}(?=\()', re.I)
_JS_OPENS = re.compile(r'\bnew\s{1,5}(?:\w{1,40}\.)?(?:win)?reg(?:istry)?\s{0,3}(?=\()', re.I)
_JS_HIVE = re.compile(r'''\bhive["']?\s{0,3}:\s{0,3}[\w.$]{0,40}?\b(hk\w{1,30})''', re.I)
_JS_KEY = re.compile(r'''\bkey["']?\s{0,3}:\s{0,3}([^\n]{1,600})''', re.I)
_JS_SETS = re.compile(r'\.set\s{0,3}(?=\()|\b(setvalue(?:_?(?:sz|dword|expand_sz|expandsz|qword))?)\s{0,3}(?=\()', re.I)
_JS_PUTS = re.compile(r'\bputvalue\s{0,3}(?=\()', re.I)
_JS_FIELDS = re.compile(r'''["'`](?P<key>hk\w{1,30}\\[^"'`\n]{1,500})["'`]\]?\s{0,40}:\s{0,40}\{|(?:["'`](?P<name>[^"'`\n]{0,200})["'`]|\b(?P<word>\w{1,60}))\s{0,5}:\s{0,40}\{\s{0,60}'''
                        r'''(?:["']?type["']?\s{0,3}:[^,\n]{1,60},\s{0,60})?["']?value["']?\s{0,3}:\s{0,3}(?P<value>[^\n}]{1,400})''', re.I)
_ROOT = re.compile(r'\bhk(?:ey_\w{1,30}|cu|lm|cr|cc|u)\b', re.I)
# an object of Windows that scripts of every language use (WScript.Shell)
_CS_OPENS = re.compile(r'\bregistry(?:hive)?\.(currentuser|localmachine|classesroot|users|currentconfig)\b[^;\n]{0,120}?\.(?:open|create)subkey\s{0,3}(?=\()', re.I)
_CS_SETS = re.compile(r'(?:\b(registry))?\.setvalue\s{0,3}(?=\()', re.I)
_CS_FILES = re.compile(r'\bfile\.(copy|move|writeallbytes|writealltext|appendalltext|writealllines|create)\s{0,3}(?=\()|\.(downloadfile)\w{0,9}\s{0,3}(?=\()', re.I)
_CS_SERVICES = re.compile(r'\bservicecontroller\s{0,3}(?=\([^)\n]{1,200}\))', re.I)
_CS_FOLDERS = {'startup': START_UP, 'commonstartup': START_UP, 'applicationdata': '%appdata%', 'localapplicationdata': '%localappdata%', 'commonapplicationdata': '%programdata%', 'system': r'c:\windows\system32',
               'windows': r'c:\windows', 'userprofile': '%userprofile%', 'desktop': r'%userprofile%\Desktop', 'desktopdirectory': r'%userprofile%\Desktop', 'mydocuments': r'%userprofile%\Documents',
               'personal': r'%userprofile%\Documents', 'programfiles': r'c:\program files', 'programfilesx86': r'c:\program files (x86)'}
_SHELL_SETS = re.compile(r'[.:]regwrite\s{0,3}(?=\()', re.I)
_LINKS = re.compile(r'[.:]createshortcut\s{0,3}(?=\()', re.I)
_LINK_FIELDS = re.compile(r'\.(targetpath|arguments)\s{0,5}=(?!=)\s{0,5}([^\n;]{1,400})', re.I)
_WRITES_TEXT = re.compile(r'[.:]write(?:lines)?\s{0,3}(?=\()', re.I)
_HOSTS = re.compile(r'\\etc\\hosts$', re.I)
_LUA_WRITES = re.compile(r'\bio\.open\s{0,3}(?=\()', re.I)
_IN_START_UP = re.compile(r'start menu\\programs\\startup\\', re.I)
_AHK_CALLS = re.compile(r'^[ \t{}]{0,40}(?:\w{1,40}[ \t]{0,5}:=[ \t]{0,5})?(regwrite|filecopy|fileappend|urldownloadtofile|download)\b[ \t]{0,5}(,|(?=\()|(?=[^\s=:]))([^\n]{0,2000})', re.I | re.M)
_REMOVABLE = re.compile(r'''\bdrive_removable\b|\bgetdrivetype\w?\([^\n]{0,80}==\s{0,3}2\b|\bdrivetype\.removable\b|\bisremovable\b|\bisusb\b|\bdriveget(?:drive|list)?\b[^\n]{0,40}\bremovable\b|["']removable["']''', re.I)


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


# (what a program says that goes through the drives; without it a name of one letter is no drive)
_DRIVES = re.compile(r'''drive|removable|\busb|\bpsutil\b|ascii_(?:upper|lower|letters)|["'][c-z]:|abcdefg|defgh|efghi''')


class _Reader:
    """Works out what an expression says, as far as the text itself gives the parts."""
    def __init__(self, text, python, low):
        self.python, self.low, self.names, self.known = python, low, {}, {}
        self.drives = bool(_DRIVES.search(low))
        for m in itertools.islice(_SETS.finditer(text), 5000):
            self.names.setdefault(m[1].lower(), m[2])

    def finds(self, rx, text, most, *words):
        """The places of a pattern, looked for only when one of the words is in the text (far quicker than any pattern)."""
        return itertools.islice(rx.finditer(text), most) if any(x in self.low for x in words) else ()

    def name(self, x, deep):
        x = x.lower()
        if x in self.names and deep < 3:
            if (x, deep) not in self.known:                         # (worked out once: names can stand for each other many times over)
                self.known[x, deep] = self.say(self.names[x], deep + 1)
            return self.known[x, deep]
        return '%' + x.lstrip('$')[:20] + ('_' if len(x) == 1 and not self.drives else '')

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
                out.append('%temp%' if 'tmp' in m['place'].lower() else '%temp%\\' if 'temp' in m['place'].lower() else '%userprofile%')
            elif m['folder']:
                out.append(_CS_FOLDERS.get(m['folder'].lower(), '%x'))
            elif m['csenv']:
                out.append('%' + m['csenv'] + '%')
            elif m['self']:
                out.append('%~f0')
            elif m['macro']:
                out.append(_KNOWN.get(m['macro'].lower(), '%x'))
            elif m['number']:
                out.append(m['number'] if not re.search(r'\[\s*$', x[:m.start()]) else '')       # (not the 0 of list[0])
            elif m['name'].lower() not in ('none', 'str', 'and', 'or', 'if', 'else', 'r', 'f'):
                out.append(self.name(m['name'], deep))
        return ('\\' if 'join(' in x or 'combine(' in x.lower() or re.search(r'["\')\w]\s{0,3}/\s{0,3}["\']', x) else '').join(t for t in out if t)[:2000].replace('%temp%\\\\', '%temp%\\')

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
    for m in say.finds(_OPENS, text, MOST, 'openkey', 'createkey'):
        a = _call(text, m.end(), True)
        if len(a) > 1:
            root = re.search(r'hkey_\w+', a[0], re.I) or re.search(r'hkey_\w+', say.names.get(a[0].lower(), ''), re.I)
            opens.append((m.start(), _key((root[0] if root else 'hkey') + '\\' + say.say(a[1]))))
    at = [x[0] for x in opens]
    for m in say.finds(_PY_SETS, text, MOST, 'setvalue'):
        a = _call(text, m.end(), True)
        if m[1] and len(a) >= 5:
            i = bisect.bisect_left(at, m.start()) - 1               # the key that was opened last before this
            if i >= 0:
                yield m.start(), _reg(opens[i][1], say.say(a[1]), say.say(a[4]))
        elif not m[1] and len(a) >= 4 and (root := re.search(r'hkey_\w+', a[0], re.I)):
            yield m.start(), _reg(_key(root[0] + '\\' + say.say(a[1])), '', say.say(a[3]))
    for m in say.finds(_PY_SAVES, text, MOST, 'save' + 'key'):
        i = bisect.bisect_left(at, m.start()) - 1
        if i >= 0:
            yield m.start(), 'reg save ' + opens[i][1] + ' file'
    for m in say.finds(_PY_COPIES, text, MOST, 'shutil.', 'copyfile'):
        a = _call(text, m.end(), True)
        if len(a) >= 2:
            yield m.start(), f'copy "{say.say(a[0])}" "{say.say(a[1])}"'
    for m in say.finds(_PY_WRITES, text, MOST, 'startup', 'hosts'):
        a = _call(text, m.end(), True)
        if len(a) >= 2 and (m[2] or re.match(r'''(?:mode\s{0,3}=\s{0,3})?["'][wax]''', a[1])):
            yield from _written(m, say.say(a[1 if m[2] else 0]), text, say)
    yield from _shell(text, say)


def _written(m, place, text='', say=None, what=None):
    """A file that is written: worth a line only in the folder whose programs Windows starts, or when it is the list of names that
    Windows asks before it asks the internet."""
    place = place.replace('/', '\\')
    if _IN_START_UP.search(place):
        yield m.start(), f'copy "%x" "{place}"'
    elif say and _HOSTS.search(place):
        if what is None:
            what = ' '.join(say.say(a[0]) for x in itertools.islice(_WRITES_TEXT.finditer(text, m.end(), m.end() + 3000), 40) if (a := _call(text, x.end(), True)))
        for k, x in enumerate(re.split(r'\\n|\n', what)[:40]):
            yield m.start() + k, f'echo {x.strip()} >> {place}'


def _shell(text, say):
    """What the object WScript.Shell is told to do."""
    for m in say.finds(_SHELL_SETS, text, MOST, 'regwrite'):
        a = _call(text, m.end(), True)
        if len(a) >= 2:
            key, _, name = _key(say.say(a[0])).rpartition('\\')
            yield m.start(), _reg(key, name, say.say(a[1]))
    for m in say.finds(_LINKS, text, 50, 'createshortcut'):
        a = _call(text, m.end(), True)
        has = {x[1].lower(): say.say(x[2]) for x in _LINK_FIELDS.finditer(text, m.end(), m.end() + 1500)}
        if a and a[0] and 'targetpath' in has:
            yield m.start(), f'$s = $w.CreateShortcut("{say.say(a[0])}"); $s.Arguments = "{has.get("arguments", "")}"; $s.TargetPath = "{has["targetpath"]}"'


def _javascript(text, say):
    for m in say.finds(_JS_WRITES, text, MOST, 'startup', 'hosts', 'copyfile'):
        a = _call(text, m.end(), True)
        two = m[1].lower() in ('copyfile', 'rename')
        if len(a) > two:
            place = say.say(a[1 if two else 0])
            if two and place[:1] == '\\' and _REMOVABLE.search(text, max(0, m.start() - 1500), m.start()):
                place = '%d:' + place                               # (the letter of the drive comes out of a list)
            if two and re.match(r'(?:[a-z]|%\w{1,20}):?\\', place, re.I) and say.say(a[0]) == '%~f0':
                yield m.start(), f'copy "%~f0" "{place}"'
            else:
                yield from _written(m, place, text, say, None if two or len(a) < 2 else say.say(a[1]))
    yield from _shell(text, say)
    opens = []                                                      # the packages for the registry, each with calls of its own
    for m in say.finds(_JS_OPENS, text, MOST, 'hive', 'winreg'):
        a = ','.join(_call(text, m.end(), True))
        hive, key = _JS_HIVE.search(a), _JS_KEY.search(a)
        if key:
            opens.append((m.start(), _key((hive[1] if hive else 'hklm') + '\\' + say.say(_first(key[1])).strip('\\'))))
    for m in say.finds(_OPENS, text, MOST, 'openkey', 'createkey'):
        a = _call(text, m.end(), True)
        if len(a) > 1 and (root := _ROOT.search(a[0])):
            opens.append((m.start(), _key(root[0] + '\\' + say.say(a[1]))))
    opens.sort()
    at = [x[0] for x in opens]
    for m in say.finds(_JS_SETS, text, 5000, 'setvalue', *(['.set'] if opens else [])):
        a = _call(text, m.end(), True) if m[1] or opens else []
        i = bisect.bisect_left(at, m.start()) - 1
        if m[1] and len(a) >= 5 and (root := _ROOT.search(a[0])):
            yield m.start(), _reg(_key(root[0] + '\\' + say.say(a[1])), say.say(a[2]), say.say(a[4]))
        elif i >= 0 and len(a) >= 3 and (m[1] or re.search(r'\breg_', a[1], re.I)):
            yield m.start(), _reg(opens[i][1], say.say(a[1 if m[1] else 0]), say.say(a[2]))
    for m in say.finds(_JS_PUTS, text, MOST, 'putvalue'):
        key = ''
        for x in _JS_FIELDS.finditer(text, m.end(), m.end() + 4000):
            if x['key']:
                key = _key(x['key'].replace('\\\\', '\\'))
            elif key:
                yield m.start(), _reg(key, x['name'] or x['word'] or '', say.say(_first(x['value'])))


def _csharp(text, say):
    opens = []
    for m in say.finds(_CS_OPENS, text, MOST, 'subkey'):
        a = _call(text, m.end(), True)
        if a:
            opens.append((m.start(), _key({'currentuser': 'hkcu', 'localmachine': 'hklm', 'classesroot': 'hkcr', 'users': 'hku'}.get(m[1].lower(), 'hkcc') + '\\' + say.say(a[0]))))
    at = [x[0] for x in opens]
    for m in say.finds(_CS_SETS, text, MOST, 'setvalue'):
        a = _call(text, m.end(), True)
        i = bisect.bisect_left(at, m.start()) - 1
        if m[1] and len(a) >= 3:
            yield m.start(), _reg(_key(say.say(a[0])), say.say(a[1]), say.say(a[2]))
        elif not m[1] and i >= 0 and len(a) >= 2:
            yield m.start(), _reg(opens[i][1], say.say(a[0]), say.say(a[1]))
    for m in say.finds(_CS_FILES, text, MOST, 'startup', 'hosts', 'file.copy', 'file.move'):
        a = _call(text, m.end(), True)
        two = (m[1] or m[2]).lower() in ('copy', 'move', 'downloadfile')
        if len(a) <= two:
            continue
        place = say.say(a[1 if two else 0])
        if two and not m[2] and say.say(a[0]) == '%~f0':
            if ':' not in place and place[:1] != '%' and _REMOVABLE.search(text, max(0, m.start() - 1500), m.start()):
                place = '%d:\\' + place.lstrip('\\')
            yield m.start(), f'copy "%~f0" "{place}"'
        else:
            yield from _written(m, place, text, say, '' if two or len(a) < 2 else say.say(a[1]))
    for m in say.finds(_CS_SERVICES, text, 100, 'servicecontroller'):
        a = _call(text, m.end(), True)
        if a and re.search(r'\.stop\s{0,3}\(', text[m.end():m.end() + 800], re.I):
            yield m.start(), f'net stop "{say.say(a[0])}"'


def _first(x):
    """An expression up to the comma or bracket that ends it."""
    depth, quote = 0, ''
    for k, c in enumerate(x):
        if quote:
            quote = '' if c == quote else quote
        elif c in '"\'`':
            quote = c
        elif c in '([{':
            depth += 1
        elif c in ')]},':
            if not depth:
                return x[:k]
            depth -= c != ','
    return x


def _lua(text, say):
    itself = [m.end() for m in _LUA_WRITES.finditer(text) if text.startswith('(arg[0]', m.end())]
    yield from _shell(text, say)
    for m in itertools.islice(_LUA_WRITES.finditer(text), MOST):
        a = _call(text, m.end(), True)
        if len(a) >= 2 and re.match(r'''["'][wa]''', a[1]):
            place = say.say(a[0])
            if re.match(r'(?:[a-z]|%\w{1,20}):\\', place, re.I) and any(m.start() - 1500 < x < m.start() for x in itself):
                yield m.start(), f'copy "%~f0" "{place}"'
            else:
                yield from _written(m, place, text, say)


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
    low = text.lower()
    if not any(x in low for x in _WORDS):
        return []
    say = _Reader(text, ext not in ('au3', 'ahk'), low)
    calls = {'py': _python, 'pyw': _python, 'au3': _autoit, 'ahk': _autohotkey, 'lua': _lua, 'cs': _csharp}.get(ext, _javascript)(text, say)
    usb, out = None, []
    for at, line in sorted(calls):
        line = line.replace('\n', ' ')
        if line.startswith('copy "%~f0"'):
            if usb is None:
                usb = [m.start() for m in itertools.islice(_REMOVABLE.finditer(text), MOST)]
            if any(at - 3000 < x < at for x in usb):
                line = 'drivetype = removable; ' + line
        out.append(line)
    if _WMI[0] in low and (m := _WMI[1].search(low)) and _WMI[2].search(low):         # (a list of these entries, or what takes them away, writes none)
        out.append('Set-Wmi' + 'Instance -Class ' + m[0])
    return out
