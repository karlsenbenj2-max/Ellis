# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""Browser extensions: is one of them malware, and did one of them change? Nothing is run and nothing is sent: only files and the browser's
own settings are read (tests/test_extwatch.py).

Many bad extensions were honest for years and turned with an update. So Ellis remembers what each one looked like (Watch) and looks again when
one is new or different. What counts as proof comes from others: the browser's maker calls it malware, a script of it is on a list of malware,
or it talks to a server that is on one. What its scripts do is a strong sign (pagethief.py, fetchrun.py and the signs here), and so is a script
that is no longer the one the store gave out. What an extension may do is only a weak one: honest ones need wide rights too."""
import base64
import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
import zipfile
import zlib

import engine as E
import fetchrun as F
import pagethief as T

SURE = 85                       # points from which on it is called malware
LISTED = 'its browser\'s maker lists it as malware'
UNWANTED = 'its browser\'s maker lists it as unwanted software'
WEAK = 'its browser\'s maker warns of a security hole in it'
REMOVED = 'it was taken out of the store for breaking the store\'s rules'
GONE = 'it is no longer in the store'
BLOCKED = 'Firefox blocks it'
RESTRICTED = 'Firefox advises against it'
HASH = 'a script in it is on the MalwareBazaar list of malware'
SERVER = 'talks to a server that is on a list of malware servers'
ALTERED = 'a script in it is not the one the store gave out: it was changed on this PC, or it is damaged'
HIDES = 'keeps you from opening the page on which extensions are removed'
CHATS = 'sends your chats with an AI assistant to an address on the internet'
CHAT_KEY = 'sends what keeps you signed in at an AI assistant to an address on the internet'
STRIPS = 'takes away the protection that websites have against foreign code'
PUTS = 'takes away the protection of websites and puts code into them that it got from a server'

_p = F._p
MOST_FILES, MOST_BYTES, MOST_CHECKED = 60, 24 << 20, 3000
# Said with no points when a limit above left a script out, so that "no sign of malware" is not read as "all was read".
CUT = 'Ellis did not read all of its scripts: some are larger or more than it reads'
SLOW = 'Ellis did not read all of its scripts this time'
READ_ERRORS = (OSError, KeyError, RuntimeError, ValueError, TypeError, AttributeError, NotImplementedError, zipfile.BadZipFile, zlib.error)


def _number(x):
    return x if isinstance(x, int) and not isinstance(x, bool) else 0


def maker_says(s):
    """[(points, reason)] for what the browser itself (Chrome, Edge, Brave, ...) noted about this extension in its settings: its maker's list of
    bad extensions, and what the store says about it."""
    store = s.get('cws-info') if isinstance(s.get('cws-info'), dict) else {}
    state = {_number(s.get('blacklist_state')), _number(s.get('extension_telemetry_service_blocklist_state'))}
    bits, broke = _number(s.get('omaha_blocklist_state')), _number(store.get('violation-type'))
    if 1 in state or bits & 1 or broke == 1:
        return [(100, LISTED)]
    if 4 in state or bits & 8:
        return [(45, UNWANTED)]
    if 3 in state or bits & 4 or broke == 2:
        return [(25, REMOVED)]
    if 2 in state or bits & 2:
        return [(25, WEAK)]
    return [(5, GONE)] if store.get('is-present') is True and store.get('is-live') is False else []


def firefox_says(a):
    """The same for an entry in Firefox's list."""
    return {2: [(60, BLOCKED)], 1: [(25, RESTRICTED)]}.get(_number(a.get('blocklistState')), [])


# ----------------------------------------------------------------------------- is each script still the one from the store?
def _tree(b):
    """The checksum the store keeps of a file: one for each 4,096 bytes, then one for each 128 of those, until one is left."""
    h = [hashlib.sha256(b[i:i + 4096]).digest() for i in range(0, len(b), 4096)] or [hashlib.sha256(b'').digest()]
    while len(h) > 1:
        h = [hashlib.sha256(b''.join(h[i:i + 128])).digest() for i in range(0, len(h), 128)]
    return base64.urlsafe_b64encode(h[0]).decode().rstrip('=')


def altered(folder, until=None):
    """The scripts and pages in the folder of an extension from the store that are not as the store gave them out, or were not in it. The browser
    itself rewrites the manifest, the texts and some pictures, so those are not compared."""
    until = until or time.monotonic() + 3
    try:
        with open(os.path.join(folder, '_metadata', 'verified_contents.json'), 'rb') as f:
            signed = json.loads(f.read(8 << 20))
        text = signed[0]['signed_content']['payload']
        want = {}
        for part in json.loads(base64.urlsafe_b64decode(text + '=' * (-len(text) % 4)))['content_hashes']:
            if (part.get('format'), part.get('block_size', 4096), part.get('hash_block_size', 4096)) == ('treehash', 4096, 4096):
                want.update((x['path'].lower(), x['root_hash']) for x in part['files'])
    except (*READ_ERRORS, IndexError, RecursionError):
        return []
    out, n = [], 0
    for root, dirs, files in os.walk(folder if want else ''):
        dirs[:] = [d for d in dirs if d != '_metadata']
        for name in files:
            n += 1
            if n > MOST_CHECKED or time.monotonic() > until:
                return out
            if not name.lower().endswith(('.js', '.mjs', '.cjs', '.html', '.htm', '.wasm')):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, folder).replace('\\', '/')
            try:
                if os.path.getsize(path) > 32 << 20:
                    continue
                with open(path, 'rb') as f:
                    if want.get(rel.lower()) != _tree(f.read()):
                        out.append(rel)
            except OSError:
                continue
    return out


# ----------------------------------------------------------------------------- what its scripts do
_NAMED_IN = re.compile(r'(?:\bimportScripts\(|\bfrom\s{0,3}|\bimport\s{0,3}\(?\s{0,3}|\bfiles\s{0,3}:\s{0,3}\[|\bsrc\s{0,3}=\s{0,3}|,)\s{0,3}'
                       r'["\']([\w./@-]{1,150}\.m?js)["\']')
_LISTENER = re.compile(r'\b(?:chrome|browser)\.runtime\.onMessage\.addListener\(\s{0,3}(?:async\s{0,3})?(?:function\s{0,3}[\w$]{0,40}\s{0,3})?\(?\s{0,3}'
                       r'([\w$]{1,60}|\{[^{}\n]{1,200}\})')
_MESSAGE = re.compile(r'\b(?:chrome|browser)\.runtime\.sendMessage\s{0,3}\(')
_KIND = re.compile(r'(?:===?\s{0,3}|\bcase\s{1,3})["\']([\w:./-]{1,60})["\']')
_PLACE = 'fetch("https://passed-on.ellis.invalid/",'
_AI = re.compile(r'https?://(?:[\w-]{1,30}\.)?(?:chatgpt\.com|openai\.com|claude\.ai|gemini\.google\.com|deepseek\.com|perplexity\.ai|grok\.com|copilot\.microsoft\.com)'
                 r'(?=[/"\'`])', re.I)
_AI_KEY = _p(r'/api/auth/sess~~ion\b')
_AI_CHAT = _p(r'data-message-~~author-role|data-message-id|\.ds-mark~~down|\.font-claude-|conver~~sation-turn|/backend-api/conver~~sation\b')
_READ = re.compile(r'(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}=(?!=)[^;]{0,300}?\.(?:inner|text)(?:Text|Content|HTML)\b')
_ITS_PAGE = _p(r'["\'`/](?:chrome|edge|brave|opera|about):(?://|\\/\\/)?(?:exten~~sions|addons)')
_LEAVES = _p(r'\b(?:chrome|browser)\.tabs\.(?:rem~~ove\s{0,3}\(|upd~~ate\s{0,3}\([^()\n]{0,80}\{\s{0,3}url\b|goBack\s{0,3}\()')
_SEES = re.compile(r'\b(?:chrome|browser)\.(?:tabs\.on(?:Updated|Activated|Created)|webNavigation\.on\w{4,24})\.addListener\s{0,3}\(')
_POLICY = _p(r'content-secu~~rity-policy', re.I)
_OFF = re.compile(r'["\']?operation["\']?\s{0,3}:\s{0,3}["\']remove["\']|\.filter\(|\.splice\(|\bdelete\b')
_SOME_SITES = re.compile(r'["\']?(?:requestDomains|initiatorDomains|domains|tabIds)["\']?\s{0,3}:\s{0,3}\[')
_RULES = re.compile(r'\b(?:declarativeNetRequest\.update(?:Dynamic|Session)Rules|onHeadersReceived\.addListener)\s{0,3}\(')
_RUNS_IN = _p(r'\b(?:scripting\.execute~~Script|tabs\.execute~~Script)\s{0,3}\(')
_OWN_CODE = _p(r'\bnew\s{1,3}Func~~tion\s{0,3}\(\s{0,3}[A-Za-z_$]|(?<![\w$])\(?(?:0\s{0,3},\s{0,3})?ev~~al\)?\s{0,3}\(\s{0,3}[A-Za-z_$]|'
               r'createEle~~ment\(\s{0,3}["\']script["\']\s{0,3}\)[^}]{0,400}?\.(?:text(?:Content)?|innerHTML)\s{0,3}=\s{0,3}[A-Za-z_$]')
_FETCHED = re.compile(r'(?<![\w$.])(?:fetch\s{0,3}\(|new\s{1,3}WebSocket\s{0,3}\()')
_ADDRESS = re.compile(r'["\'`]((?:https?|wss?)://[\w.-]{4,200}(?::\d{1,5})?(?:/[\w./?=&%~+-]{0,300})?)')


def _main_scripts(man):
    """The scripts that run by themselves, as the manifest names them: (in the background, in pages)."""
    def names(*lists):
        flat = [x for y in lists if isinstance(y, list) for x in y]
        return list(dict.fromkeys(x.lstrip('/').replace('\\', '/') for x in flat if isinstance(x, str) and '..' not in x and ':' not in x))[:40]
    try:
        back = man.get('background') if isinstance(man.get('background'), dict) else {}
        pages = [x.get('js') for x in man.get('content_scripts') or [] if isinstance(x, dict)]
        return names([back.get('service_worker'), back.get('page')], back.get('scripts')), names(*pages)
    except (AttributeError, TypeError):
        return [], []


def _named_more(man):
    """Does the manifest name more scripts than _main_scripts takes?"""
    try:
        back = man.get('background') if isinstance(man.get('background'), dict) else {}
        pages = [x.get('js') for x in man.get('content_scripts') or [] if isinstance(x, dict)]
        lists = ([back.get('service_worker'), back.get('page')], back.get('scripts')), pages
        return any(len({x for y in group if isinstance(y, list) for x in y if isinstance(x, str)}) > 40 for group in lists)
    except (AttributeError, TypeError):
        return False


class Package:
    """The files of an installed extension: a folder, or the one file of Firefox (.xpi)."""

    def __init__(self, where, man=None):
        self.where, self.box, self.man = where, None, man or {}
        self.cut = set()            # CUT and/or SLOW, once a script was left out
        if os.path.isfile(where):
            self.box = zipfile.ZipFile(where)
            try:
                if self.box.getinfo('manifest.json').file_size > 1 << 20:
                    raise ValueError('not a manifest')
                self.man = json.loads(self.box.read('manifest.json').decode('utf-8-sig'))
            except BaseException:
                self.close()
                raise

    def close(self):
        if self.box:
            self.box.close()

    def read(self, name, most=4 << 20):
        """What is in this file, or nothing when it is too large, missing or broken."""
        try:
            if self.box:
                return self.box.read(name) if self.box.getinfo(name).file_size <= most else b''
            with open(os.path.join(self.where, *name.split('/')), 'rb') as f:
                return f.read(most)
        except READ_ERRORS:
            return b''

    def scripts(self, until):
        """[(name, what is in it, runs in pages)]: the scripts that start by themselves, and those which they name."""
        back, pages = _main_scripts(self.man)
        todo, out, seen, size = [(x, False) for x in back] + [(x, True) for x in pages], [], set(), 0
        while todo and len(out) < MOST_FILES and size < MOST_BYTES and time.monotonic() < until:
            name, page = todo.pop(0)
            if name in seen:
                continue
            seen.add(name)
            data = self.read(name)
            if self.size(name) > 4 << 20:               # (left out, or of a folder only the first 4 MB are read)
                self.cut.add(CUT)
            if not data:
                continue
            size += len(data)
            out.append((name, data, page))
            if len(todo) > 300:
                continue
            text = data[:F.MOST].decode('utf-8', 'replace')
            for _, m in zip(range(40), _NAMED_IN.finditer(text)):
                other = m[1]
                if other.startswith(('./', '../')):
                    other = os.path.normpath(os.path.join(os.path.dirname(name), other)).replace('\\', '/')
                if not other.startswith('..'):
                    todo.append((other.lstrip('/'), page))
        if any(x not in seen for x, _ in todo):
            self.cut.add(SLOW if len(out) < MOST_FILES and size < MOST_BYTES else CUT)
        if _named_more(self.man):
            self.cut.add(CUT)
        return out

    def size(self, name):
        """The size of this file, 0 when it cannot be told."""
        try:
            if self.box:
                return self.box.getinfo(name).file_size
            return os.path.getsize(os.path.join(self.where, *name.split('/')))
        except READ_ERRORS:
            return 0


def _passed_on(text):
    """What the background sends on to an address on the internet of the messages that come from the pages: [(kind of the message or '', its
    fields or {'*'} for all of it)]."""
    out = []
    for _, m in zip(range(10), _LISTENER.finditer(text)):
        part, name = text[m.end():m.end() + 6000], m[1]
        for _, x in zip(range(20), T._SEND.finditer(part)):
            call = F._call(part, x.end(), 1500)
            if not T._open_address(call, text, m.end() + x.start()):
                continue
            kinds = _KIND.findall(part, max(x.start() - 600, 0), x.start())
            if name[0] == '{':
                fields = {y for y in re.findall(r'[\w$]{1,60}', name) if F._uses(call, {y})}
            else:
                fields = set(re.findall(r'(?<![\w$.])' + re.escape(name) + r'\.([\w$]{1,60})', call))
                if not fields and F._uses(call, {name}):
                    fields = {'*'}
            if fields:
                out.append((kinds[-1] if kinds else '', fields - {'type', 'action', 'kind', 'cmd'} or {'*'}))
    return out


def _as_sent(text, passed):
    """The text of a script in a page in which each message that the background sends on stands as if it was sent right there."""
    out, last = [], 0
    for _, m in zip(range(60), _MESSAGE.finditer(text)):
        call = F._call(text, m.end(), 1500)
        if any((not kind or kind in call) and ('*' in fields or any(re.search(r'(?<![\w$.])' + re.escape(x) + r'(?![\w$])', call) for x in fields))
               for kind, fields in passed):
            out += [text[last:m.start()], _PLACE]
            last = m.end()
    return ''.join(out) + text[last:] if out else ''


def _chats(text):
    """Is what stands in the window of an AI assistant, or what keeps one signed in there, sent somewhere else?"""
    if not (_AI_KEY.search(text) or _AI_CHAT.search(text)):
        return []
    text = _AI.sub('', text)                                # (to its own site it may be sent)
    for _, m in zip(range(10), _AI_KEY.finditer(text)):
        names = {y[1] for y in re.finditer(r'(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}=(?!=)[^;\n]{0,160}?\bacce' r'ssToken\b', text[m.start():m.start() + 1200])}
        F._runs_it(text, m, F._NOTHING, names)
        start = max(text.rfind('\n', 0, m.start()), m.start() - 200, 0)
        names |= set(re.findall(r'([A-Za-z_$][\w$]{0,60})\s{0,3}=(?!=)', text[start:m.start()])) if start else set()
        if names and T._goes_out(text, m.start(), names):
            return [(50, CHAT_KEY)]
    for _, m in zip(range(20), _AI_CHAT.finditer(text)):
        start = max(m.start() - 300, 0)
        names = {y[1] for y in _READ.finditer(text[start:m.start() + 1200])}
        if names and T._goes_out(text, start, names):
            return [(35, CHATS)]
    return []


def _hides(text):
    for _, m in zip(range(10), _ITS_PAGE.finditer(text)):
        near = text[m.end():m.end() + 300]
        if _LEAVES.search(near) and _SEES.search(text, max(m.start() - 1200, 0), m.start()):
            return True
    return False


def _strips(pack, texts):
    """Does it remove, for all websites, the line with which a site forbids foreign code?"""
    try:
        sets = (pack.man.get('declarative_net_request') or {}).get('rule_resources') or []
        for x in sets[:20]:
            rules = json.loads(pack.read(str(x.get('path', '')).lstrip('/')) or b'[]')
            for y in rules[:5000] if len(sets) < 20 else []:
                heads = (y.get('action') or {}).get('responseHeaders') or []
                cond = y.get('condition') or {}
                if any(h.get('operation') == 'remove' and _POLICY.search(str(h.get('header'))) for h in heads) \
                        and not any(cond.get(k) for k in ('requestDomains', 'initiatorDomains', 'domains')) \
                        and str(cond.get('urlFilter', '*')).strip('|*') in ('', 'http', 'https', '://', 'http://', 'https://'):
                    return True
    except (*READ_ERRORS, RecursionError):
        pass
    for text in texts:
        for _, m in zip(range(10), _RULES.finditer(text)):
            part = text[max(m.start() - 1500, 0):m.end() + 1500]
            if (x := _POLICY.search(part)) and _OFF.search(part, max(x.start() - 500, 0), x.end() + 300) and not _SOME_SITES.search(part):
                return True
    return False


def _servers(texts):
    """The servers on a list of malware that the scripts name. A script with hundreds of addresses is itself a list, as a blocker has one."""
    for text in texts:
        found = list(dict.fromkeys(m[1] for _, m in zip(range(4000), _ADDRESS.finditer(text))))
        if len({x.split('/')[2] for x in found}) > 150:
            continue
        for url in found:
            try:
                parts = urllib.parse.urlsplit(re.sub(r'^ws', 'http', url))
                host = E.site_name(parts.hostname or '')
            except ValueError:
                continue
            if host and (E._link_listed(parts.geturl(), parts, host) or E._link_c2(parts, host) or any(d in E.INTEL_DOMAINS for d in [host] + E._parents(host))):
                return host
    return ''


def _code(pack, until):
    found = {}

    def add(pts, why):
        found[why] = max(pts, found.get(why, 0))
    scripts = pack.scripts(until)
    for _, data, _ in scripts:
        if hashlib.sha256(data).hexdigest() in E.INTEL_HASHES:
            add(100, HASH)
    texts = [(data[:F.MOST].decode('utf-8', 'replace'), page) for _, data, page in scripts]
    passed = [x for text, page in texts if not page for x in _passed_on(text)]
    for text, page in texts:
        if time.monotonic() > until:
            pack.cut.add(SLOW)
            break
        both = [text] + ([y] if passed and (y := _as_sent(text, passed)) else [])
        for x in both:
            for pts, why in T.signs(x) + F.signs('js', x) + _chats(x):
                if pts >= 35:
                    add(pts, why)
        if _hides(text):
            add(50, HIDES)
    whole = [x for x, _ in texts]
    if (host := _servers(whole)):
        add(SURE, f'{SERVER} ({host})')
    if _strips(pack, whole):
        rights = pack.man.get('permissions') or []
        puts = 'userScripts' not in rights and any(_RUNS_IN.search(x) and _OWN_CODE.search(x) for x in whole)
        if puts and any(_FETCHED.search(x) for x, page in texts if not page):
            add(50, PUTS)
        else:
            add(15, STRIPS)
    for why in pack.cut:
        add(0, why)
    return found


def code(where, man=None, until=None):
    """[(points, reason)] for what the scripts of an installed extension do, the worst first. `where`: its folder, or its .xpi file (Firefox)."""
    until, pack = until or time.monotonic() + 3, None
    try:
        pack = Package(where, man)
        return sorted(((p, w) for w, p in _code(pack, until).items()), reverse=True)
    except (*READ_ERRORS, RecursionError):
        return []
    finally:
        if pack:
            pack.close()


def rules():
    """With which rules and lists of malware an extension was looked at: after new ones each is read again."""
    return '|'.join([E.RULES_REV] + [str(len(x)) for x in (E.INTEL_HASHES, E.INTEL_URLS, E.INTEL_DOMAINS, E.INTEL_C2)])


def mark(where):
    """What its files look like from outside (names, sizes, times): as long as this stays the same, its scripts need not be read again."""
    try:
        if os.path.isfile(where):
            st = os.stat(where)
            return f'{st.st_size}:{st.st_mtime_ns}'
        h, n = hashlib.blake2b(digest_size=12), 0
        for root, dirs, files in os.walk(where):
            dirs.sort()
            for name in sorted(files):
                if name.lower().endswith(('.js', '.mjs', '.cjs', '.html', '.htm', '.json', '.wasm')) and '_locales' not in root:
                    st = os.stat(os.path.join(root, name))
                    h.update(f'{root}|{name}|{st.st_size}|{st.st_mtime_ns}'.encode('utf-8', 'surrogatepass'))
                    n += 1
                    if n >= MOST_CHECKED:
                        return h.hexdigest()
        return h.hexdigest() if n else ''
    except OSError:
        return ''


# ----------------------------------------------------------------------------- what it may do, in plain words
RIGHTS = {'cookies': 'read what keeps you signed in on websites', 'debugger': 'control pages the way a developer can',
          'nativeMessaging': 'talk to programs on this PC', 'proxy': 'send your traffic through another computer',
          'management': 'switch off or remove other extensions', 'clipboardRead': 'read what you copied', 'history': 'read the list of pages you visited',
          'desktopCapture': 'record your screen', 'tabCapture': 'record what a tab shows', 'webRequest': 'watch what websites load',
          'downloads': 'start downloads', 'privacy': 'change the privacy settings of the browser'}
EVERYWHERE = 'read and change every website you open'


def may(perms, everywhere):
    """What an extension with these rights may do, the widest right first."""
    return ([EVERYWHERE] if everywhere else []) + [v for k, v in RIGHTS.items() if k in perms]


def verdict(level, points):
    """One plain sentence on whether it is malware."""
    if points >= SURE:
        return 'This is malware. Remove it in the browser now, then change the passwords you used in that browser.'
    return {'high': 'It behaves like malware. Remove it, unless you know exactly why it does this.',
            'medium': 'Ellis cannot say that it is safe. Keep it only if you know it and need it.'}.get(level, 'Ellis found no sign of malware in it.')


def remembered(path):
    """What Watch wrote down, to spare reading the same scripts again. Nothing when there is no such file."""
    return Watch(path, None).seen


def overview(audit, known):
    """For the Tools page: each extension once, with the browsers it is in, the worst first."""
    records, out = [], {}
    audit(records, known)
    for r in records:
        x = out.setdefault((r['key'].split('|', 2)[2], r['level'], tuple(r['why'])), {
            'name': r['name'], 'level': r['level'], 'points': r['points'], 'browsers': [], 'says': verdict(r['level'], r['points']),
            'why': r['why'][:5], 'may': may(r['perms'], r['everywhere'])[:4], 'read': not any(not p for p, _ in r['code'])})
        browser = r['browser'].split(' (')[0]
        if browser not in x['browsers']:
            x['browsers'].append(browser)
    return sorted(out.values(), key=lambda x: (-LEVELS.index(x['level']), x['name'].lower())), {r['key']: r for r in records}


# ----------------------------------------------------------------------------- new and changed ones
LEVELS = ('low', 'medium', 'high', 'critical')
KEEP_GONE = 30 * 24 * 3600      # seconds an extension that was removed is remembered


class Watch:
    """Remembers what each extension looked like and tells what is new. audit(records, known): syscheck.audit_extensions."""
    AGAIN = 600                 # seconds after which everything is looked at, also when no file of a browser changed

    def __init__(self, path, audit, clock=time.time):
        self.path, self.audit, self.clock = path, audit, clock
        self.lock, self.looked, self.stamp = threading.Lock(), None, None
        self.seen, self.fresh = {}, True
        try:
            with open(path, encoding='utf-8') as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get('seen'), dict):
                self.seen, self.fresh = {k: v for k, v in d['seen'].items() if isinstance(v, dict)}, False
        except (OSError, ValueError, RecursionError):
            pass

    def due(self, stamp):
        """Is it time to look? stamp: anything that is different once a browser wrote its settings."""
        now = self.clock()
        if self.looked is not None and stamp == self.stamp and 0 <= now - self.looked < self.AGAIN:
            return False
        self.looked, self.stamp = now, stamp
        return True

    def look(self):
        """[(level, title, detail, path)] of what is new since the last look."""
        with self.lock:
            return self._look()

    def _look(self):
        now, records, out = self.clock(), [], []
        self.audit(records, self.seen)
        for r in records:
            was, key = self.seen.get(r['key']), r['key']
            if was is None:
                if not self.fresh or r['level'] in ('high', 'critical'):
                    out.append(self._news(r, None))
            elif (x := self._news(r, was)):
                out.append(x)
            self.seen[key] = {k: r[k] for k in ('name', 'version', 'perms', 'everywhere', 'loc', 'level', 'mark', 'rules', 'code')} | {'at': int(now)}
        here = {r['key'] for r in records}
        for key in [k for k, v in self.seen.items() if k not in here and now - _number(v.get('at')) > KEEP_GONE]:
            del self.seen[key]
        self.fresh = False
        self._save()
        return out

    def _news(self, r, was):
        about = f'{r["browser"]}: {r["name"]}'
        gained = [x for x in may(r['perms'], r['everywhere']) if was and x not in may(was.get('perms') or [], was.get('everywhere'))]
        higher = not was or LEVELS.index(r['level']) > (LEVELS.index(was['level']) if was.get('level') in LEVELS else 0)
        if was and not higher and not gained:
            return None
        bad = r['level'] in ('high', 'critical')
        if was is None:
            title = f'New browser extension {"that is malware" if r["level"] == "critical" else "that behaves like malware" if bad else "added"}: {about}'
        elif higher and r['level'] != 'low':
            title = (f'A browser extension turned out to be malware: {about}' if r['level'] == 'critical' else
                     f'A browser extension changed and now behaves like malware: {about}' if bad else f'A browser extension changed: {about}')
        else:
            title = f'A browser extension may do more than before: {about}'
        lines = [verdict(r['level'], r['points'])]
        if r['why']:
            lines.append('Why: ' + '; '.join(r['why'][:6]) + '.')
        if gained:
            lines.append('New: it may now ' + ', '.join(gained) + '.')
        elif (x := may(r['perms'], r['everywhere'])) and not was:
            lines.append('It may ' + ', '.join(x[:5]) + '.')
        if was and was.get('version') != r['version']:
            lines.append(f'It went from version {was.get("version")} to {r["version"]}.')
        lines.append(f'To remove it: open the extensions page of {r["browser"].split(" (")[0]}, find it and choose Remove.')
        return (r['level'] if higher or not was else 'low'), title, '\n'.join(lines), r['path']

    def _save(self):
        tmp = self.path + '.tmp'
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump({'seen': self.seen}, f, separators=(',', ':'))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except (OSError, ValueError):
            pass                                            # (it is written again after the next look)
