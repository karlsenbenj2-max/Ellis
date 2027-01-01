# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Programs that fetch more code from the internet and run it in their own language, so that no shell and no file is ever seen; and programs
that send the keys of a programmer away. Nothing is run and nothing is fetched: the text is read (tests/test_fetchrun.py).

What was fetched is followed by its names, from the call that fetches to the call that runs: `const {data} = await axios.get(u)`, `.then(r =>`,
`s.on('data', c => d += c)`. Both must be there, close together, and tied by a name. An ordinary program that fetches data, or one that uses
eval for something else, gets nothing."""
import bisect
import functools
import itertools
import re
import time


def _p(t, flags=0):
    return re.compile(t.replace('~~', ''), flags)


MOST = 8 * 2 ** 20
NEAR = 2500                     # letters between the call that fetches and the one that runs
SECONDS = 2                     # for one file; an ordinary one takes a few thousandths
LIBRARY = 300_000               # letters; a file of this size loads parts of itself, so an address that cannot be told says nothing
CALLS = 400                     # calls that fetch, looked at in one file

HIDDEN = 'fetches code from an address that is hidden in it, and runs it'
BARE = 'fetches code from a bare address on the internet and runs it'
OTHER = 'fetches code from the internet and runs it inside itself'
SAVES = {'hidden': (55, 'fetches a file from an address that is hidden in it, and starts it'), 'bare': (50, 'fetches a file from a bare address on the internet and starts it'),
         'open': (30, 'fetches a file from the internet and starts it')}      # (as many installers do)
SENDS = 'sends keys or passwords of a programmer to an address on the internet'
OBEYS = 'takes commands from an address on the internet and runs them'
SEEKS = 'searches your files for wallets, recovery words or passwords and sends them away'
TAKES = 'sends files of a browser, a wallet or a game account, with which others can sign in as you, to an address on the internet'
SENDS_ENV = 'sends all settings of its surroundings, with the keys in them, to an address on the internet'

NODE, PYTHON = {'js', 'mjs', 'cjs', 'ts', 'mts', 'cts'}, {'py', 'pyw', 'pth', 'ipynb'}

_LIBS = r'(?:axios|got|superagent|needle|phin|bent|undici|node-?_?fetch|request|ky|https?|follow-redirects)'
_JS_FETCH = _p(r'(?<![\w$.])(?:' + _LIBS + r'|fetch|GM_xmlhttpRequest|GM\.xmlHttpRequest|require\(\s{0,3}["\'](?:node:)?' + _LIBS + r'["\']\s{0,3}\)(?:\.https?)?)(?:\.(?:get|post|request|default|fetch))?\s{0,3}\(', re.I)
_JS_RUN = _p(r'(?<![\w$])(?:ev~~al\)?|Func~~tion(?:(?:\.constructor|\["constructor"\])\)?)?|vm\.(?:run\w{4,20}|compileFunction)|Script)\s{0,3}\('
             r'|["\']vm["\']\s{0,3}\)\.(?:run\w{4,20}|compileFunction)\s{0,3}\(|\._com~~pile\s{0,3}\(|\.constructor\.constructor\s{0,3}\(|\b(?:tabs|scripting)\.executeScript\s{0,3}\((?=[\s\S]{0,800}?(?:\bcode\b|\beval\b|Function\b|[\"\']script[\"\']))|(?<=then\()\s{0,3}ev~~al\s{0,3}\)')
_PY_FETCH = _p(r'(?<![\w.])(?:(?:requests|httpx|cloudscraper|session|sess|client)\.(?:get|post)|(?:urllib\d?\.)?(?:request\.)?urlopen|\w{1,20}\.urlopen|\w{1,20}\.getresponse|\w{1,20}\.recv)\s{0,3}\(')
_PY_RUN = _p(r'(?<![\w.])(?:builtins\.|__buil~~tins__\.)?(?:ex~~ec|ev~~al)\s{0,3}\(|\bmar~~shal\.loads\s{0,3}\(|\btarget\s{0,3}=\s{0,3}(?:ex~~ec|ev~~al)\s{0,3},\s{0,3}args\s{0,3}='
             r'|\bgetattr\(\s{0,3}(?:builtins|__buil~~tins__)\s{0,3},\s{0,3}["\']ex~~ec["\']\s{0,3}\)\s{0,3}\(|__dict__\[\s{0,3}["\']ex~~ec["\']\s{0,3}\]\s{0,3}\(')
_ONE_LINE = {'php': _p(r'\b(?:ev~~al|assert|create_func~~tion)\s{0,3}\([^;\n]{0,200}?\b(?:file_get_con~~tents|curl_exec)\s{0,3}\(([^;\n]{0,300})', re.I),
             'rb': _p(r'\b(?:ev~~al|instance_ev~~al|class_ev~~al)\b[\s(]{1,5}[^;\n]{0,100}?\b(?:URI\.open|open|Net::HTTP\.get(?:_response)?)\s{0,3}\(([^;\n]{0,300})'),
             'pl': _p(r'\bev~~al\b[\s(]{1,5}[^;\n]{0,100}?\bget\s{0,3}\(([^;\n]{0,300})')}

_NAME = r'[A-Za-z_$][\w$]{0,60}'
_SET_BEFORE = re.compile(r'(' + _NAME + r'|\{[^{}\n]{1,200}\})\s{0,3}(?::\s{0,3}[\w.<>\[\]]{1,60}\s{0,3})?=\s{0,3}(?:[\s(]|await\b|JSON\.parse\(|json\.loads\(|\(?await\s|[\w.]{1,40}(?=[.]))*$')
_STEP = re.compile(r'\.(?:then|catch)\(\s{0,5}(?:async\s{1,3})?(?:function\s{0,3}\w{0,30}\s{0,3})?\(?\s{0,5}(\{[^{}\n]{1,200}\}|' + _NAME + r')'
                   r'|\.on\(\s{0,3}["\'](?:data|response)["\']\s{0,3},\s{0,3}(?:function\s{0,3})?\(?\s{0,3}(' + _NAME + r')'
                   r'|(?<![\w$.])(' + _NAME + r'|\{[^{}\n]{1,200}\})\s{0,3}\+?=(?![=>])(?=\s{0,3}([^;\n]{1,600}))'
                   r'|\bas\s{1,3}(\w{1,60})\s{0,3}:')
_CALLED_BACK = re.compile(r'(?:,|\bonload\s{0,3}:)\s{0,5}(?:async\s{1,3})?(?:function\s{0,3}\w{0,30}\s{0,3}\(([^()\n]{0,200})\)|\(([^()\n]{0,200})\)\s{0,3}=>|(' + _NAME + r')\s{0,3}=>)')
_NAMES = re.compile(_NAME)
_REMARKS = re.compile(r'^[ \t]*(?:(?://|#(?!!))[^\n]*|/?\*(?:[^*\n]|\*(?!/))*)', re.M)          # (what stands behind the end of a remark is code)
_TEXTS = re.compile(r'"(?:[^"\\\n]|\\.){0,3000}"|\'(?:[^\'\\\n]|\\.){0,3000}\'')

_JOINED = re.compile(r'"[ \t]{0,3}\+[ \t]{0,3}"|\'[ \t]{0,3}\+[ \t]{0,3}\'')       # "ab" + "cd"
_ADDRESS = re.compile(r'https?://([^/\s"\'`:$)\\]{1,200})', re.I)
_IP = re.compile(r'(?!127\.|10\.|192\.168\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}$')
_HIDES = re.compile(r'\batob\s{0,3}\(|["\']base64["\']|\bb(?:64|32|85)decode\b|\bfromCharCode\b|\bfromhex\b|\[::-1\]|\.reverse\(\)|\brot_?13\b|\bunhexlify\b', re.I)
# Where makers keep code that is meant to be loaded: old install lines, plugins, scripts for a web page. The other rules still see these.
# Not the places under those names where anybody can put a file or have things sent to: a script, a form, a store, a snippet.
_MAKERS = re.compile(r'^(?!(?:script|docs|drive|sites)\.google\.com$|(?:[\w.-]{1,100}\.)?(?:storage|firebasestorage|firestore|sheets)\.googleapis\.com$|gist\.github(?:usercontent)?\.com$)(?:[^\n]{0,200}\.)?(?:maven\.org|apache\.org|python\.org|nodejs\.org|nuget\.org|rubygems\.org|rust-lang\.org|dot\.net|docker\.com|unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|esm\.sh|skypack\.dev|deno\.land|pypa\.io|python-poetry\.org|pypi\.org|npmjs\.(?:org|com)|github\.com|github\.io'
                     r'|githubusercontent\.com|gitlab\.com|bitbucket\.org|googleapis\.com|gstatic\.com|google\.com|microsoft\.com|packagecontrol\.io|localhost|example)$', re.I)



_BUCKETS = re.compile(r'https?://storage\.googleapis\.com/(?:chrome-for-testing-public|chrome-infra|chromium-browser-snapshots|flutter_infra_release|dart-archive|golang|kubernetes-release|gvisor|bazel|minikube)/(?!\S{0,300}\.\.)', re.I)
_HEADERS = re.compile(r'\bheaders["\']?\s{0,3}[:=]\s{0,3}\{(?:[^{}]|\{[^{}]{0,300}\}){0,1500}\}', re.I)
_SHELLS_ = re.compile(r'(?:.*[\\/])?(?:sh|bash|zsh|dash|ksh|cmd|powershell|pwsh|python[\d.]*w?|node|perl|ruby|php|bun|deno|wscript|cscript|mshta|rundll32|regsvr32|msiexec|start|explorer|reg|sc|schtasks|wmic|net|netsh|bitsadmin|certutil|installutil|msbuild|regasm|regsvcs|cmstp|forfiles|curl|wget|env|sudo|nohup|xargs|ssh|wsl|javaw?|eval|exec|'
                       r'osascript|[gmn]?awk|su|doas|busybox|lua(?:jit)?|runas|mmc|timeout|nice|dotnet|at|batch|tclsh|py|npx|bunx|uvx?|setsid|stdbuf|pkexec|launchctl|systemd-run|'
                       r'script|expect|gdb|find|watch|strace|chroot|unshare|flock|parallel|csh|tcsh|fish|ash|cscript|control|hh|pcalua|conhost|wt)(?:\.exe)?$', re.I)
_PROGRAM_ = re.compile(r'\s{0,5}\[?\s{0,5}(?:(sys\.executable)\s{0,3},\s{0,3}["\']-m["\']|["\']([^"\'\n ]{1,200})["\'])\s{0,3}(?=[,\]])')


def fixed(part):
    """Does a call start a program that stands in it, and no shell? Then what comes in is only a word for that program."""
    m = _PROGRAM_.match(part)
    return bool(m and (m[1] or not _SHELLS_.match(m[2])) and not re.search(r'\bshell["\']?\s{0,3}[=:](?!=)\s{0,3}(?:True\b|true\b|1\b|!0|["\'])', part))


_TABLE = re.compile(r'(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}=\s{0,3}\{\s{0,20}(?:["\'][^"\'\n]{1,80}["\']|\w{1,60})\s{0,3}:\s{0,3}["\'\[]')


# What may stand behind and in front of the name of such a table. It is not its own any more when something is put into it later, or when the name is given to
# something else: what a function is given, what a loop goes through, one of several that are set at once.
_PUT_IN = re.compile(r'\s{0,3}(?:\[[^\[\]\n]{1,200}\]\s{0,3}(?:=(?!=)|[+|?]{1,2}=)|\.(?:update|setdefault|__setitem__)\s{0,3}\(|\.[\w$]{1,60}\s{0,3}=(?!=)|\|=|:=|=>)'
                     r'|\s{1,3}(?:in|of)\b|\s{0,3}(?:,\s{0,3}[\w$]{1,40}\s{0,3}){1,5}[\]})]?\s{0,3}=(?![=>])|\s{0,3}[,:=)]')
_TAKEN_OUT = re.compile(r'\[\s{0,3}(?!["\']|-?\w{0,30}\s{0,3}:)[^\[\]\n]{1,200}\]|\.get\(\s{0,3}(?!["\'])[^()\n]{1,100}\)')
_FILLED = re.compile(r'\b(?:assign|merge|extend)\s{0,3}\(\s{0,3}$|\bas\s{1,3}$')
_GIVEN_TO = re.compile(r'\b(?:def|function)\b[^()\n]{0,80}\((?:[^()\n]{0,200},)?\s{0,5}\*{0,2}$|\blambda\b(?:[^:\n]{0,200},)?\s{0,5}\*{0,2}$')
_ARROW = re.compile(r'\s{0,3}(?:,[^()\n]{0,300})?\)\s{0,3}=>')
_IN_LIST = re.compile(r'\((?:[^()\n]{0,200},)?\s{0,5}$')


def _not_own(text, start, end):
    """Is the name of a table, here in the text, given something from elsewhere?"""
    before = text[max(start - 30, 0):start]
    if _FILLED.search(before):
        return True
    if not (after := _PUT_IN.match(text, end)):
        return False
    sign = after[0].strip()
    if sign not in ('in', 'of', ',', ':', '=', ')') and sign[:1] != ',':
        return True
    before = text[max(start - 300, 0):start].rpartition('\n')[2]
    if sign in ('in', 'of'):
        return re.search(r'\bfor\b[^\n]{0,60}$', before) is not None
    if len(sign) > 1:
        return re.search(r'(?:^|[;{\[(,])[ \t]{0,40}(?:(?:const|let|var)\s{1,3}[\[{]?\s{0,3})?$', before) is not None
    return _GIVEN_TO.search(before) is not None or _ARROW.match(text, end) is not None and _IN_LIST.search(before) is not None


_WORD = re.compile(r'(?<![\w$.])[\w$]{1,61}+')
MISSES = 300_000


class Places:
    """Where names stand as words of their own. A plain word is found many times faster than a pattern; but in one endless word, or a text made of parts of
    the names, nearly every find is none: after so many of those every word is looked up once, for all names together."""

    def __init__(self, text):
        self.text, self.left, self.words = text, MISSES, None

    def of(self, name):
        text, size, at = self.text, len(name), self.text.find(name) if self.left else -2
        while at >= 0 and self.left:
            end = at + size
            if not (at and (text[at - 1].isalnum() or text[at - 1] in '_$.')) and not (text[end:end + 1].isalnum() or text[end:end + 1] in ('_', '$')):
                yield at
            else:
                self.left -= 1
            at = text.find(name, end)
        if at != -1:
            if self.words is None:
                self.words = {}
                for m in _WORD.finditer(text):
                    self.words.setdefault(m[0], []).append(m.start())
            at, found = max(at, 0), self.words.get(name, ())
            yield from found[bisect.bisect_left(found, at):]


_KEPT = {}                      # speed: {function: (what it was asked, what it said)}, for this module, listeners.py and orders.py read the same text


def _once(f):
    """f, which looks at its arguments only and not at the clock, with its last answer kept until forget() or the next question."""
    def g(*asked):
        had = _KEPT.get(f)
        if had is None or had[0] != asked:
            had = _KEPT[f] = asked, f(*asked)
        return had[1]
    return functools.wraps(f)(g)


def forget():
    _KEPT.clear()


def own_tables(text):
    """JOBS[what came in]: the command is one of the program's own."""
    had = _KEPT.get(own_tables)
    if had and had[0] == text:
        return had[1]
    out = _own_tables(text)
    if out is not None:                                 # (None: the time was up. Ask again next time)
        _KEPT[own_tables] = text, out
    return text if out is None else out


def _own_tables(text):
    until, cut, places = time.monotonic() + SECONDS, [], None
    for name in {m[1] for _, m in zip(range(50), _TABLE.finditer(text))}:
        places = places or Places(text)
        uses, sets = [], 0
        for k, at in enumerate(places.of(name)):
            end = at + len(name)
            sets += _IS_SET.match(text, end) is not None
            if sets > 1 or _not_own(text, at, end):
                uses = []
                break
            if m := _TAKEN_OUT.match(text, end):
                uses.append((at, m.end()))
            if (m or not k % 100) and time.monotonic() > until:
                return None
        cut += uses
    out, at = [], 0
    for start, end in sorted(cut):
        if start >= at:
            out += [text[at:start], 'own_entry_']
            at = end
    return ''.join(out) + text[at:]


_IS_SET = re.compile(r'\s{0,3}=(?![=>])')


def _where(arg, text, at):
    """How the address is given: 'hidden', 'bare', 'maker' (known, or this PC), 'open', or '' when it cannot be told."""
    if m := re.match(r'\s{0,5}(?:\{[^{}]{0,200}?\burl\s{0,3}:\s{0,3})?(' + _NAME + r')\s{0,3}(?=[,)}]|$)', arg):
        found = None
        for found in re.finditer(r'(?<![\w$.])' + re.escape(m[1]) + r'\s{0,3}=(?!=)\s{0,3}([^;\n]{1,400})', text[max(at - 20000, 0):at]):
            pass
        arg = found[1] if found else ''
    if _HIDES.search(re.sub(r'\bheaders["\']?\s{0,3}[:=]\s{0,3}\{(?:[^{}]|\{[^{}]{0,300}\}){0,1500}\}', '', arg)):
        return 'hidden'
    if not (m := _ADDRESS.search(arg)):
        return ''
    host = m[1].rpartition('@')[2]
    return 'bare' if _IP.match(host) else 'maker' if _MAKERS.search(host) or _BUCKETS.match(arg, m.start()) or re.match(r'[\d.]+$|\[', host) else 'open'


_ALIAS = re.compile(r'^[ \t]*import[ \t]+(requests|httpx|cloudscraper|urllib\.request|subprocess|marshal|os)[ \t]+as[ \t]+(\w{1,40})', re.M)
_TAKEN = re.compile(r'^[ \t]*from[ \t]+(requests|httpx|cloudscraper)[ \t]+import[ \t]+(get|post)(?:[ \t]+as[ \t]+(\w{1,40}))?', re.M)
_BACKTICKS = re.compile(r'(\b(?:require|import)\(\s{0,3})`([\w:@/.-]{1,60})`')
_FROM = re.compile(r'^[ \t]*from[ \t]+(subprocess|os)[ \t]+import[ \t]+(\([^()]{1,1000}\)|[^\n(]{1,500})', re.M)
_CALLS_OF = {'subprocess': frozenset('run Popen call check_call check_output getoutput getstatusoutput'.split()), 'os': frozenset(('sys' 'tem', 'popen', 'start' 'file'))}
_BY_INDEX = re.compile(r'(?<=[\w$)\]])\[\s{0,3}(["\'])([A-Za-z_$][\w$]{1,40})\1\s{0,3}\]')


_INLINE = re.compile(r'(?<![\w.])__import__\(\s{0,3}["\']([A-Za-z_]\w{0,60})(?:\.\w{1,60}){0,5}["\']\s{0,3}\)|(?<![\w.])importlib\.import_module\(\s{0,3}["\']([A-Za-z_][\w.]{0,120})["\']\s{0,3}\)')
_INLINE_AS = re.compile(r'(?<![\w.])(\w{1,40})\s{0,3}=\s{0,3}(requests|httpx|cloudscraper|urllib\.request|urllib)\s{0,3}(?=[;\n]|$)')


@_once
def _plain_names(ext, text):
    """The text with the usual names: import requests as r -> requests, axios["get"] -> axios.get"""
    if ext in NODE:
        text = _BACKTICKS.sub(r"\1'\2'", text) if '(`' in text else text
        return _BY_INDEX.sub(r'.\2', text) if '["' in text or "['" in text else text
    more = set()
    taken = set()
    for m in itertools.islice(_FROM.finditer(text), 20):           # from subprocess import run, PIPE as P -> subprocess.run(
        for x in re.sub(r'#[^\n]*', '', m[2]).strip('()').split(','):
            call, _, own = (y.strip() for y in x.strip().partition(' as '))
            taken |= {(m[1], y, own or y) for y in (_CALLS_OF[m[1]] if call == '*' else {call} & _CALLS_OF[m[1]])}
    for of, call, own in sorted(taken)[:40]:
        if not re.search(r'\bdef[ \t]{1,5}' + re.escape(own) + r'\s{0,3}\(', text):      # (not a function of the program itself)
            text = re.sub(r'(?<![\w.])' + re.escape(own) + r'(?=\s{0,3}\()', of + '.' + call, text)
    if '__import__' in text or 'import_module' in text:            # __import__('requests').get(u), r = __import__('requests')
        text = _INLINE.sub(lambda m: m[1] or m[2], text)
        more = {(m[2], m[1]) for m in _INLINE_AS.finditer(text)}
    for name, own in sorted(more | {(m[1], m[2]) for m in _ALIAS.finditer(text)})[:20]:
        text = re.sub(r'(?<![\w.])' + own + r'\.(?=\w)', name + '.', text)
    for name, call, own in sorted({(m[1], m[2], m[3] or m[2]) for m in _TAKEN.finditer(text)})[:5]:
        text = re.sub(r'(?<![\w.])' + own + r'(?=\s{0,3}\()', name + '.' + call, text)
    return text


def _passes_on(text, after, names, run):
    """Does a function of the program itself get it, and run it?"""
    places, done = None, set()
    for _, x in zip(range(100), re.finditer(r'(?<![\w$.])(' + _NAME + r')\s{0,3}\(', after)):
        if x[1] in _NO_FUNCTION or x[1] in done or not _uses(_call(after, x.end(), 600), names):
            continue
        done.add(x[1])
        places = places or Places(text)
        made = next((y for at in places.of(x[1]) if (y := _HAS_ONE.match(text, at + len(x[1])))
                     and (y[2] or re.search(r'(?<![\w$.])(?:function|def)\s{1,5}$', text[max(at - 15, 0):at]))), None)
        if made:
            given, body = set(_NAMES.findall(made[1] or made[2])), text[made.end():made.end() + 1500]
            if any(_uses(_call(body, y.end(), 1500) if y[0].endswith('(') else body[y.end():y.end() + 200], given) for _, y in zip(range(20), run.finditer(body))):
                return True
    return False


_HAS_ONE = re.compile(r'\s{0,3}\(([^()\n]{1,200})\)|\s{0,3}=\s{0,3}(?:async\s{0,3})?(?:function\s{0,3}\w{0,30}\s{0,3})?\(?([^()=\n]{1,200})\)?\s{0,3}(?:=>|\{)')
_NO_FUNCTION = set('if for while switch catch function return await async print require import def elif with str len open typeof'.split())


def _call(text, i, most=3000):
    """What stands between the brackets that open just before i."""
    depth, j, end = 1, i, min(len(text), i + most)
    while j < end:
        c = text[j]
        if c in '"\'`':
            k = text.find(c, j + 1, end)
            while k > 0 and text[k - 1] == '\\':
                k = text.find(c, k + 1, end)
            j = k if k > 0 else j
        elif c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
            if not depth:
                return text[i:j]
        j += 1
    return text[i:end]


def _uses(part, names):
    return bool(names) and any(x in names for x in _NAMES.findall(_TEXTS.sub('""', part)))


def _runs_it(text, m, run, names=None):
    """Is what this call fetches handed to a call that runs code? names: gets the names under which it is known."""
    before = text[max(m.start() - 400, 0):m.start()]
    for x in run.finditer(before):                      # eval((await axios.get(u)).data)
        if len(_call(before, x.end())) == len(before) - x.end():
            return True
    names = set() if names is None else names
    if x := _SET_BEFORE.search(before[-300:]):
        names.update(_NAMES.findall(x[1]))
    if re.search(r'\breturn\s[\w.\s(]{0,60}$', before[-200:]) and (made := re.findall(r'\bdef\s{1,5}(\w{1,60})\s{0,3}\(', text[max(m.start() - 1500, 0):m.start()])):
        names.add(made[-1])                             # def load(): return requests.get(u).text
    inside = _call(text, m.end())
    if x := _CALLED_BACK.search(inside):
        got = _NAMES.findall(x[1] or x[2] or x[3] or '')
        names.update(got[1:] if len(got) > 1 else got)  # (error, answer, body)
    after = text[m.end():m.end() + NEAR]
    steps = sorted([(x.start(), 0, x) for x in _STEP.finditer(after)] + [(x.start(), 1, x) for x in run.finditer(after)], key=lambda x: x[:2])
    chain = True
    for _, runs, x in steps[:300]:
        if runs:
            if run is not _JS_RUN and run is not _PY_RUN and x[0].endswith('(') and fixed(_call(after, x.end(), 1500)):
                continue
            if x[0].endswith(')') or _uses(_call(after, x.end(), 1500) if x[0].endswith('(') else after[x.end():x.end() + 200], names):
                return True
        elif x[1]:
            if chain or names:
                names.update(_NAMES.findall(x[1]))
        elif x[2] or x[5]:
            names.add(x[2] or x[5])
        elif _uses(x[4], names):
            names.update(_NAMES.findall(x[3]))
    return bool(names) and run is not _NOTHING and _passes_on(text, after, names, run)


# A file is saved: (path, what is written). And something is started.
_JS_SAVE = re.compile(r'\b(?:writeFile(?:Sync)?|outputFile(?:Sync)?|createWriteStream|Bun\.write)\s{0,3}\(')
_JS_START = _p(r'(?<![\w$])(?<!/\.)(?<!/[gimsuy]\.)(?!require\(\s{0,3}[\"\'][^\"\'\n]{1,200}\.json[\"\'])(?:(?:[\w$]{1,30}|\))\.)?(?:ex~~ec|exec~~File|sp~~awn|fork|ex~~ecSync|exec~~FileSync|sp~~awnSync|execa|require|import)\s{0,3}\(')
_PY_SAVE = _p(r'\bopen\s{0,3}\(|\burlre~~trieve\s{0,3}\(|(?<![\w.])(\w{1,60})\.write_(?:bytes|text)\s{0,3}\(')
_PY_START = _p(r'\bsubpro~~cess\.\w{2,20}\s{0,3}\(|\bos\.(?:sys~~tem|popen|start~~file|exec\w{1,3}|spawn\w{1,3})\s{0,3}\(|(?<![\w.])(?:Popen|check_call|check_output)\s{0,3}\(')
_PY_FILE = _p(r'(?<![\w.])(?:(?:requests|httpx|cloudscraper|session|sess|client)\.(?:get|post)|(?:urllib\d?\.)?(?:request\.)?url(?:open|re~~trieve)|\w{1,20}\.(?:urlopen|urlre~~trieve|getresponse))\s{0,3}\(')
_COMMON = set('os path fs process sys tempfile __dirname __file__ join tmpdir str gettempdir env environ TEMP TMP HOME resolve cp child_process Path pathlib shell True False None stdio detached node'.split())
_FILE_TEXT = re.compile(r'["\'`]([^"\'`\n]{0,200}[\\/])?([\w .$-]{1,80}\.\w{1,5}|\w{2,60})["\'`]')


def _files(part):
    """The names by which a call knows a file: its variables, and the last part of a path that is written out."""
    said = {x[1].rpartition('.')[0].lower() if x[1].lower().endswith('.js') else x[1].lower() for x in _FILE_TEXT.findall(part) if '.' in x[1] or '/' in x[0]}
    return (set(_NAMES.findall(_TEXTS.sub('""', part))) - _COMMON) | {'"' + x for x in said}


def _first(part):
    """The first of the values in a call."""
    depth = 0
    for i, c in enumerate(part):
        depth += (c in '([{') - (c in ')]}')
        if c == ',' and not depth:
            return part[:i]
    return part


def _saves_it(text, m, js):
    """Is what this call fetches saved as a file that is started afterwards?"""
    save, start = (_JS_SAVE, _JS_START) if js else (_PY_SAVE, _PY_START)
    after = text[m.start():m.end() + NEAR]
    if not (starts := [_call(after, x.end(), 800) for _, x in zip(range(50), start.finditer(after)) if not _CARRIES.match(_call(after, x.end(), 800))]):
        return False
    names = set()
    _runs_it(text, m, _NOTHING, names)
    names -= _COMMON
    begin = max(m.start() - 300, 0)
    near = text[begin:m.end() + NEAR]
    at = m.start() - begin
    for x in [y for _, y in zip(range(50), save.finditer(near))]:
        part = _call(near, x.end(), 1500)
        if x[0].startswith(('urlre', 'Bun')) or 'create' in x[0] or (js and at < x.start()) or x.start() > at or x.end() + len(part) + 200 > at:
            where, what = _first(part), part
        else:
            continue
        if 'create' in x[0]:
            mine = _pipes(near, names) or x.start() < at + 1500
        elif 'retrieve' in x[0]:
            where, mine = part[len(where) + 1:], x.end() == m.end() - begin
        elif not js and x[1]:
            where, mine = x[1], _uses(part, names) or x.start() < at < x.end() + len(part)
        elif not js:                                    # open(p, "wb").write(d), and "as f:" with f.write(d) after it
            if not re.search(r'["\'][wax]b?\+?["\']', part):
                continue
            rest = near[x.end() + len(part):][:400]
            w = re.search(r'\.write\s{0,3}\(', rest)
            inside = x.end() + len(part) + w.end() if w else 0
            what = _call(near, inside) if w else ''
            mine = bool(w) and (_uses(what, names) or inside <= at < inside + len(what))
        else:
            what = part[len(where):]
            mine = _uses(what, names) or x.end() <= at < x.end() + len(part)
        if mine and any(_files(where) & _files(y) for y in starts):
            return True
    return False


_CARRIES = re.compile(r'\s{0,5}\[?\s{0,5}["\'](?:ffmpeg|ffprobe|tar|unzip|7za?|git|convert|magick|pdftotext|gzip|gunzip)(?:\.exe)?["\']\s{0,3},')
_NOTHING = re.compile(r'(?!)')


def _pipes(text, names):
    return any(x in names for x in re.findall(r'(' + _NAME + r')(?:\.\w{1,20})?\.pipe\(', text))


_NODE_HERE = re.compile(r'\bGM_xmlhttpRequest\b|\bGM\.xmlHttpRequest\b|\b(?:chrome|browser)\.(?:tabs|scripting|runtime|storage)\b|\brequire\(\s{0,3}["\']|\(\s{0,3}require\s{0,3}[,)]|\bprocess\.(?:env|platform|argv)|\bmodule\.exports\b|\bfrom\s{1,3}["\'](?:node:|axios|node-fetch|fs|os|path|http|child)', re.I)

# The files and commands that hold the keys of a programmer
_KEYS = _p(r'\.np~~mrc\b|\.s~~sh["\'\\/, ]{1,6}id_(?:r~~sa|ed~~25519|ecdsa)|\.a~~ws["\'\\/, ]{1,6}creden~~tials|\bgh(?:\.exe)?["\']?\s{1,3}auth\s{1,3}tok~~en\b|\.docker["\'\\/, ]{1,6}config\.json|\.kube["\'\\/, ]{1,6}config\b'
           r'|\.git-creden~~tials|\.pypirc\b|application_default_creden~~tials', re.I)
_PLACES = _p(r'\bLogin Da~~ta\b|\bLocal Extension Set~~tings\b|dis~~cord\w{0,10}[\\/"\', ]{1,8}Local Storage|Tele~~gram Desktop[\\/"\', ]{1,8}tda~~ta|\bss~~fn\b|\blogin~~users\.vdf'
             r'|\bexo~~dus\.wallet\b|\bElec~~trum[\\/"\', ]{1,8}wallets\b|\bwal~~let\.dat\b|\blogins\.json\b[^\n]{0,200}\bkey4\.db\b', re.I)
_SOUGHT = _p(r'(?:se~~ed|wal~~let|pass~~word|private.?key|mnem~~onic|meta~~mask|recov~~ery)', re.I)
_WALKS = re.compile(r'\bos\.walk\(|\breaddir(?:Sync)?\(|\brglob\(|\bglob\.glob\([^\n]{0,200}\*\*')
_HOME = re.compile(r'\bhomedir\(\)|expanduser\(|Path\.home\(|\bUSERPROFILE\b|["\'][A-Z]:[\\/]{1,2}["\']')
_ENV = _p(r'JSON\.stringify\(\s{0,3}(?:\{\s{0,3}(?:\.\.\.|env\s{0,3}:\s{0,3}))?process\.env\s{0,3}[,)}]|\bjson\.dumps\(\s{0,3}dict\(\s{0,3}os\.envi~~ron\s{0,3}\)', re.I)
_POST = re.compile(r'\bmethod\s{0,3}["\']?\s{0,3}[:=]\s{0,3}["\'](?:POST|PUT)["\']|\b(?:axios|got|needle|requests|httpx|superagent|request)(?:[\"\']\s{0,3}\))?\.(?:post|put)\s{0,3}\(|\burlopen\([^\n]{1,300}\bdata\s{0,3}=', re.I)


_ASKS = re.compile(r'\b(?:fetch|request|axios|got|urlopen|Request)\s{0,3}\(')
_WRITES = re.compile(r'\.(?:write|end|send)\s{0,3}\(')


_OWN_SIGN = re.compile(r'["\']?\bauthorization["\']?\s{0,3}:\s{0,3}[^\n}]{1,300}', re.I)

# (one key in there is how one signs in; a whole file of keys is not)
_WHOLE = re.compile(r'\s{0,3}(?:(?:await|String\(|btoa\(|encodeURIComponent\(|Buffer\.from\()\s{0,3}){0,3}(?:JSON\.stringify\(|(?:[\w$]{1,20}\.){0,2}readFile(?:Sync)?\((?![^;\n]{1,300}\)\s{0,3}\.(?:match|split|replace|slice|substr)))')


def _signed(text, head):
    """Does this sign-in line hold the whole of a file, straight or under a name?"""
    value = head.partition(':')[2]
    if any(_WHOLE.match(value, m.end()) for m in re.finditer(r'^|\$\{|\+', value)):
        return True
    for name in {m[1] for m in re.finditer(r'(?<![\w$."\'])([A-Za-z_$][\w$]{0,60})(?![\w$.\[("\'])', value)}:
        if any(_WHOLE.match(text, m.end()) for _, m in zip(range(5), re.finditer(r'(?<![\w$.])' + re.escape(name) + r'\s{0,3}=(?![=>])', text))):
            return True
    return False


def _sent(text, p):
    """What goes out with the call at p: all that stands in it, and what is written to it afterwards."""
    if p[0].endswith('(') or 'urlopen(' in p[0]:
        start = text.index('(', p.start()) + 1
    else:                                               # method: "POST", inside fetch(...)
        start = next((x.end() for x in reversed(list(_ASKS.finditer(text, 0, p.start()))) if x.end() + len(_call(text, x.end())) >= p.end()), p.start())
    whole = _call(text, start)
    out = _OWN_SIGN.sub(lambda m: m[0] if _signed(text, m[0]) else '', whole)
    after = text[start + len(whole):][:400]
    return '\n'.join([out] + [_call(after, x.end()) for x in _WRITES.finditer(after)])


_MADE_OF = re.compile(r'(?:\bfor\s{1,3}(' + _NAME + r')\s{1,3}in\s{1,3}|(?<![\w$.])(' + _NAME + r')\s{0,3}=(?![=>])\s{0,3})(?=([^;\n]{3,500}))')


def _spots(text, rx, most=300):
    """The places where this pattern fits, looked for only round its telling words: far quicker in a large file."""
    out = {}
    for word in _KEY_WORDS:
        i = text.find(word)
        while i >= 0 and len(out) < most:
            if m := rx.search(text, max(i - 60, 0), i + 300):
                out.setdefault(m.start(), m)
            i = text.find(word, i + 300)
    return list(out.values())


def _near_words(text, rx, words):
    """The matches of a pattern in their order, looked for only round the words of which each match has one: far quicker in a large file."""
    spots = []
    for word in words:
        i = text.find(word)
        while i >= 0:
            spots.append(i)
            i = text.find(word, i + 1)
    spots.sort()
    done = k = 0
    while k < len(spots):
        start, end = max(spots[k] - 120, done), spots[k] + 160
        while k < len(spots) and spots[k] - 120 <= end:
            end = max(end, spots[k] + 160)
            k += 1
        for m in rx.finditer(text, start, end):
            yield m
            done = m.end()


def _sends(text):
    """Are keys of a programmer read close to a call that sends something to an open address, and is what was read in it?"""
    out = []
    for pts, why, what in ((50, SENDS, _KEYS), (50, TAKES, _PLACES), (45, SENDS_ENV, _ENV)):
        for m in _spots(text, what):
            line = text.rfind('\n', 0, m.start()) + 1
            names = set()
            if x := re.search(r'(?<![\w$.])(' + _NAME + r')\s{0,3}=(?!=)[^;\n]{0,300}$', text[max(line, m.start() - 400):m.start()]):
                names.add(x[1])
            near = text[max(m.start() - 300, 0):m.end() + 1200]
            for x in _MADE_OF.finditer(near):               # (for f in glob(...), const m = read(d + f))
                if _uses(x[3], names) or what.search(x[3]):
                    names.add(x[1] or x[2])
            for x in re.finditer(r'\bmake_archive\(\s{0,3}["\']([\w./-]{1,60})["\']', near):      # (packed first: the name of the archive)
                if _uses(_call(near, near.index('(', x.start()) + 1), names) or what.search(_call(near, near.index('(', x.start()) + 1)):
                    near = re.sub(r'["\']' + re.escape(x[1]) + r'\.\w{2,4}["\']', ' packed_ ', near)
                    names.add('packed_')
                    break
            for p in _POST.finditer(near):
                part = near[max(p.start() - 300, 0):p.end() + 400]
                hosts = [h.rpartition('@')[2] for h in _ADDRESS.findall(part)] + re.findall(r'\bhost(?:name)?["\']?\s{0,3}:\s{0,3}["\']([\w.-]{4,100})["\']', part)
                if any(not _MAKERS.search(h) and '.' in h for h in hosts) and (_uses(sent := _sent(near, p), names) or what.search(sent)):
                    out.append((pts, why))
                    break
            if out and out[-1][1] == why:
                break
        else:                                               # (another way out, or after a detour)
            import sentaway
            if (spots := _spots(text, what)) and sentaway.sent(text, spots, what, strict=why != TAKES):
                out.append((pts, why))
    return out


_JS_WORDS = [x.replace('~~', '') for x in ('ev~~al', 'Func~~tion(', 'Func~~tion (', 'Func~~tion.', 'Func~~tion[', 'Func~~tion"', "Func~~tion'", '.run', 'Script(', '_com~~pile', '.constructor.', '.executeScript')]
_PY_WORDS = [x.replace('~~', '') for x in ('ex~~ec', 'ev~~al', 'mar~~shal')]
_KEY_WORDS = [x.replace('~~', '') for x in ('.np~~mrc', '.s~~sh', '.a~~ws', 'gh auth', 'gh.exe', '.docker', '.kube', '.git-creden', '.pypirc', 'application_default', 'Login Da~~ta', 'Extension Set~~tings', 'Local Storage', 'tda~~ta', 'ss~~fn', 'login~~users', 'exo~~dus.wal', 'Elec~~trum', 'wal~~let.dat', 'logins.json', 'stringify(process.env', 'stringify({', 'os.envi~~ron')]


_SAVE_WORDS = [x.replace('~~', '') for x in ('writeFile', 'createWrite~~Stream', 'outputFile', 'Bun.write')], [x.replace('~~', '') for x in ('open(', 'urlre~~trieve', '.write_')]
_START_WORDS = [x.replace('~~', '') for x in ('child_pro~~cess', 'execa', 'require(')], [x.replace('~~', '') for x in ('subpro~~cess', 'os.sys~~tem', 'os.popen', 'os.start~~file', 'os.exec', 'os.spawn')]


def _saved(text, js, until):
    if not all(any(x in text for x in words[not js]) for words in (_SAVE_WORDS, _START_WORDS)):
        return []
    got, fetch = set(), _JS_FETCH if js else _PY_FILE
    for _, x in zip(range(CALLS), (_JS_SAVE if js else _PY_SAVE).finditer(text)):       # (saving is rarer than fetching)
        if time.monotonic() > until:
            break
        for m in fetch.finditer(text, max(x.start() - NEAR, 0), min(x.end() + 300, len(text))):
            if time.monotonic() < until and not _in_remark(text, m.start()) and _saves_it(text, m, js):
                got.add(_where(_address(text, m), text, m.start()))
    return next(([SAVES[x]] for x in ('hidden', 'bare', 'open') if x in got), [])


def _address(text, m):
    """What the call that fetches is given."""
    arg = _call(text, m.end(), 600)
    if '.recv' in m[0]:
        y = re.findall(r'connect(?:ion|_ex)?\(\s{0,3}\(\s{0,3}["\']([\w.-]{3,100})["\']', text[max(m.start() - 3000, 0):m.start()])
        return "'https://" + y[-1] + "'" if y else 'unknown_'
    if 'getresponse' in m[0] and (y := re.search(r'HTTPS?Connection\(\s{0,3}([^)\n]{1,300})', text[max(m.start() - 2000, 0):m.start()])):
        arg = re.sub(r'^(["\'])', r'\1https://', y[1])
    return arg


# Commands from outside: what comes over the net is handed to a shell. "exec" is also what a search pattern does, so the shell must be known.
_SHELL_NAME = _p(r'(?<![\w$.])(' + _NAME + r'|\{[^{}\n]{1,200}\})\s{0,3}=\s{0,3}(?:await\s{1,3})?(?:require|import)\(\s{0,3}["\'](?:node:)?child_pro~~cess["\']|'
                 r'\bimport\s{1,3}(?:\*\s{1,3}as\s{1,3})?(' + _NAME + r'|\{[^{}\n]{1,200}\})\s{1,3}from\s{1,3}["\'](?:node:)?child_pro~~cess["\']')
_PY_SHELL = _p(r'\bsubpro~~cess\.\w{2,20}\s{0,3}\(|\bos\.(?:sys~~tem|popen)\s{0,3}\(')
_LISTENS = re.compile(r'(?<![\w$.])(' + _NAME + r')\.(?:on|addEventListener)\(\s{0,3}["\'](?!error|close|open|connect["\']|end|disconnect)[\w:.-]{1,40}["\']\s{0,3},')
_LINKS = r'\s{0,3}=\s{0,3}(?:new\s{1,3}[\w$.]{1,40}|(?:io|connect|require\(\s{0,3}["\'][\w.-]{1,40}["\']\s{0,3}\))(?:\.connect)?)\s{0,3}\(([^)\n]{1,300})'


@_once
def _shells(text):
    """A pattern for the calls of a shell in this Node.js program, or None."""
    whole, single = ['require\\(\\s{0,3}["\'](?:node:)?child_' + 'process["\']\\s{0,3}\\)'], []
    for _, at in zip(range(20), re.finditer(r'child_' + 'process["\']', text)):
        m = None
        for m in _SHELL_NAME.finditer(text, max(at.start() - 300, 0), at.end()):
            pass
        if not m:
            continue
        x = m[1] or m[2]
        if x[0] == '{':
            single += [y.split(':')[-1].split(' as ')[-1].strip() for y in x[1:-1].split(',') if re.match(r'\s{0,3}(?:ex' + r'ec|sp' + r'awn)', y)]
        else:
            whole.append(r'(?<![\w$.])' + re.escape(x))
    calls = '(?:' + '|'.join(whole[:10]) + r')\.(?:ex' + r'ec|sp' + r'awn)(?:Sync)?'
    # (under one more name: const run = cp.exec, const run = promisify(exec))
    again = re.compile(r'(?<![\w$.])(' + _NAME + r')\s{0,3}=\s{0,3}(?:(?:[\w$.]{1,40}|require\(["\'](?:node:)?util["\']\))\.)?(?:promisify\s{0,3}\(\s{0,3})?(?:'
                       + '|'.join([calls] + [re.escape(x) for x in single[:10] if x]) + r')\s{0,3}\)?\s{0,3}(?=[;,\n]|$)')
    single = single[:10] + [m[1] for m in itertools.islice(again.finditer(text), 10)]
    return re.compile('(?:' + '|'.join([calls] + [r'(?<![\w$.])' + re.escape(x) for x in single if x]) + r')\s{0,3}\(')


def _obeys(text, js, until):
    if not any(x in text for x in (_START_WORDS[0][:1] if js else _START_WORDS[1])):
        return []
    text = own_tables(text)
    run, got = _shells(text) if js else _PY_SHELL, set()
    for _, x in zip(range(100), run.finditer(text)):
        if time.monotonic() > until:
            break
        for m in (_JS_FETCH if js else _PY_FETCH).finditer(text, max(x.start() - NEAR, 0), x.end() + 200):
            if time.monotonic() < until and not _in_remark(text, m.start()) and _runs_it(text, m, run):
                got.add(_where(_address(text, m), text, m.start()))
        for m in _LISTENS.finditer(text, max(x.start() - NEAR, 0), x.start()) if js else ():
            to = re.search(r'(?<![\w$.])' + re.escape(m[1]) + _LINKS, text)
            if to and time.monotonic() < until and not _in_remark(text, m.start()):
                call = _call(text, text.index('(', m.start()) + 1)
                given = _CALLED_BACK.search(call)
                names = set(_NAMES.findall(given[1] or given[2] or given[3] or '')) if given else set()
                if any(_uses(_call(call, y.end(), 1500), names) for y in run.finditer(call)):
                    got.add(_where(re.sub(r'\bws(s?)://', r'http\1://', to[1]), text, to.start()))
    return [(50, OBEYS)] if got & {'hidden', 'bare', 'open'} else []


def _seeks(text):
    """Does it go through the folders of the user for files with such names, and send what it finds?"""
    for _, m in zip(range(20), _WALKS.finditer(text)):
        near = text[max(m.start() - 600, 0):m.end() + 1500]
        if len({x.lower() for x in _SOUGHT.findall(re.sub(r'\brandom\.seed\b|\benviron\b[^\n]{0,80}', '', near))}) < 2 or not _HOME.search(near):
            continue
        for p in _POST.finditer(near):
            sent = _sent(near, p)
            if (any(not _MAKERS.search(h) and '.' in h for h in _ADDRESS.findall(sent)) or _where(sent, text, max(m.start() - 600, 0) + p.start()) in ('open', 'bare', 'hidden')) and re.search(r'\bopen\(|readFile|createReadStream', sent):
                return [(50, SEEKS)]
        import sentaway
        if any(re.search(r'\bopen\(|readFile|createReadStream|InputFile\(', x) for _, x in sentaway.outs(text, max(m.start() - 600, 0), m.end() + 1500, strict=True)):
            return [(50, SEEKS)]
    return []


def _in_remark(text, i):
    line = text[text.rfind('\n', 0, i) + 1:i].lstrip()
    return line[:2] in ('//', '# ') or line[:2] in ('* ', '/*') and '*/' not in line       # (/*! name of a library */ and the whole program behind it)


_MAY = re.compile(b'|'.join(re.escape(x.encode()) for x in _JS_WORDS + _KEY_WORDS + ['child_' + 'process', 'execa', 'homedir']))
_MAY_FETCH = re.compile(rb'https?://|atob|base64|fromCharCode|wss?://', re.I)


def may(data):
    """Can a script with these bytes get a point at all? For the many small files of an app."""
    return bool(_MAY.search(data) and _MAY_FETCH.search(data))


def signs(ext, text, line=False):
    """[(points, reason)] for a program in one of the languages known here. line: it stands on the command line of Node.js."""
    text = _JOINED.sub('', text[:MOST])
    if ext in PYTHON or ext in NODE and ('child_' + 'process' in text or any(x in text for x in _JS_WORDS)):
        text = _plain_names(ext, text)
    until = time.monotonic() + SECONDS
    if ext in _ONE_LINE:
        got = [_where(m[1], text, m.start()) for _, m in zip(range(20), _ONE_LINE[ext].finditer(_REMARKS.sub('', text)))]
    elif ext in NODE or ext in PYTHON:
        fetch, run = (_JS_FETCH, _JS_RUN) if ext in NODE else (_PY_FETCH, _PY_RUN)
        out = _sends(text) if any(x in text for x in _KEY_WORDS) else []
        out += _saved(text, ext in NODE, until) + _obeys(text, ext in NODE, until) + _seeks(text)
        if not any(x in text for x in (_JS_WORDS if ext in NODE else _PY_WORDS)):
            return out
        got, done = [], 0
        for _, x in zip(range(CALLS), _near_words(text, run, _JS_WORDS if ext in NODE else _PY_WORDS)):
            start, end = max(x.start() - NEAR, done), min(x.end() + 200, len(text))
            if time.monotonic() > until:
                break
            for m in fetch.finditer(text, start, end):
                if time.monotonic() > until:
                    break
                if m.start() < done or _in_remark(text, m.start()) or not _runs_it(text, m, run):
                    continue
                done = m.end()
                got.append(_where(_address(text, m), text, m.start()))
        if ext in NODE and got and not line and not _NODE_HERE.search(text):
            got = []                                    # (a web page may load scripts of its own site like this)
        got = got + [('', x) for x in out]
    else:
        return []
    more = [x[1] for x in got if isinstance(x, tuple)]
    got = {x for x in got if isinstance(x, str)}
    best = [(60, HIDDEN)] if 'hidden' in got else [(60, BARE)] if 'bare' in got else [(50, OTHER)] if 'open' in got else [(10, OTHER)] if '' in got and len(text) < LIBRARY else []
    return best + more
