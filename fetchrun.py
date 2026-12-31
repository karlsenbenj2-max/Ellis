# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Programs that fetch more code from the internet and run it in their own language, so that no shell and no file is ever seen; and programs
that send the keys of a programmer away. Nothing is run and nothing is fetched: the text is read (tests/test_fetchrun.py).

What was fetched is followed by its names, from the call that fetches to the call that runs: `const {data} = await axios.get(u)`, `.then(r =>`,
`s.on('data', c => d += c)`. Both must be there, close together, and tied by a name. An ordinary program that fetches data, or one that uses
eval for something else, gets nothing."""
import re
import time


def _p(t, flags=0):
    return re.compile(t.replace('~~', ''), flags)


MOST = 8 * 2 ** 20
NEAR = 2500                     # letters between the call that fetches and the one that runs
SECONDS = 2                     # for one file; an ordinary one takes a few thousandths
CALLS = 400                     # calls that fetch, looked at in one file

HIDDEN = 'fetches code from an address that is hidden in it, and runs it'
BARE = 'fetches code from a bare address on the internet and runs it'
OTHER = 'fetches code from the internet and runs it inside itself'
SENDS = 'sends keys or passwords of a programmer to an address on the internet'
SENDS_ENV = 'sends all settings of its surroundings, with the keys in them, to an address on the internet'

NODE, PYTHON = {'js', 'mjs', 'cjs', 'ts', 'mts', 'cts'}, {'py', 'pyw', 'pth', 'ipynb'}

_LIBS = r'(?:axios|got|superagent|needle|phin|bent|undici|node-?_?fetch|request|ky|https?|follow-redirects)'
_JS_FETCH = _p(r'(?<![\w$.])(?:' + _LIBS + r'|fetch|require\(\s{0,3}["\'](?:node:)?' + _LIBS + r'["\']\s{0,3}\)(?:\.https?)?)(?:\.(?:get|post|request|default|fetch))?\s{0,3}\(', re.I)
_JS_RUN = _p(r'(?<![\w$])(?:ev~~al\)?|Func~~tion(?:(?:\.constructor|\["constructor"\])\)?)?|vm\.(?:run\w{4,20}|compileFunction)|Script)\s{0,3}\('
             r'|["\']vm["\']\s{0,3}\)\.(?:run\w{4,20}|compileFunction)\s{0,3}\(|\._com~~pile\s{0,3}\(|\.constructor\.constructor\s{0,3}\(')
_PY_FETCH = _p(r'(?<![\w.])(?:(?:requests|httpx|cloudscraper|session|sess|client)\.(?:get|post)|(?:urllib\d?\.)?(?:request\.)?urlopen|\w{1,20}\.urlopen|\w{1,20}\.getresponse)\s{0,3}\(')
_PY_RUN = _p(r'(?<![\w.])(?:builtins\.|__buil~~tins__\.)?(?:ex~~ec|ev~~al)\s{0,3}\(|\bmar~~shal\.loads\s{0,3}\(|\btarget\s{0,3}=\s{0,3}(?:ex~~ec|ev~~al)\s{0,3},\s{0,3}args\s{0,3}='
             r'|\bgetattr\(\s{0,3}(?:builtins|__buil~~tins__)\s{0,3},\s{0,3}["\']ex~~ec["\']\s{0,3}\)\s{0,3}\(|__dict__\[\s{0,3}["\']ex~~ec["\']\s{0,3}\]\s{0,3}\(')
_ONE_LINE = {'php': _p(r'\b(?:ev~~al|assert|create_func~~tion)\s{0,3}\([^;\n]{0,200}?\b(?:file_get_con~~tents|curl_exec)\s{0,3}\(([^;\n]{0,300})', re.I),
             'rb': _p(r'\b(?:ev~~al|instance_ev~~al|class_ev~~al)\b[\s(]{1,5}[^;\n]{0,100}?\b(?:URI\.open|open|Net::HTTP\.get(?:_response)?)\s{0,3}\(([^;\n]{0,300})'),
             'pl': _p(r'\bev~~al\b[\s(]{1,5}[^;\n]{0,100}?\bget\s{0,3}\(([^;\n]{0,300})')}

_NAME = r'[A-Za-z_$][\w$]{0,60}'
_SET_BEFORE = re.compile(r'(' + _NAME + r'|\{[^{}\n]{1,200}\})\s{0,3}(?::\s{0,3}[\w.<>\[\]]{1,60}\s{0,3})?=\s{0,3}(?:[\s(]|await\b|JSON\.parse\(|json\.loads\(|\(?await\s|[\w.]{1,40}(?=[.]))*$')
_STEP = re.compile(r'\.then\(\s{0,5}(?:async\s{1,3})?(?:function\s{0,3}\w{0,30}\s{0,3})?\(?\s{0,5}(\{[^{}\n]{1,200}\}|' + _NAME + r')'
                   r'|\.on\(\s{0,3}["\'](?:data|response)["\']\s{0,3},\s{0,3}(?:function\s{0,3})?\(?\s{0,3}(' + _NAME + r')'
                   r'|(?<![\w$.])(' + _NAME + r'|\{[^{}\n]{1,200}\})\s{0,3}\+?=(?![=>])\s{0,3}([^;\n]{1,600})'
                   r'|\bas\s{1,3}(\w{1,60})\s{0,3}:')
_CALLED_BACK = re.compile(r',\s{0,5}(?:async\s{1,3})?(?:function\s{0,3}\w{0,30}\s{0,3}\(([^()\n]{0,200})\)|\(([^()\n]{0,200})\)\s{0,3}=>|(' + _NAME + r')\s{0,3}=>)')
_NAMES = re.compile(_NAME)
_REMARKS = re.compile(r'^[ \t]*(?://|\*|/\*|#(?!!))[^\n]*', re.M)
_TEXTS = re.compile(r'"(?:[^"\\\n]|\\.){0,3000}"|\'(?:[^\'\\\n]|\\.){0,3000}\'')

_JOINED = re.compile(r'"[ \t]{0,3}\+[ \t]{0,3}"|\'[ \t]{0,3}\+[ \t]{0,3}\'')       # "ab" + "cd"
_ADDRESS = re.compile(r'https?://([^/\s"\'`:$)\\]{1,200})', re.I)
_IP = re.compile(r'(?!127\.|10\.|192\.168\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}$')
_HIDES = re.compile(r'\batob\s{0,3}\(|["\']base64["\']|\bb(?:64|32|85)decode\b|\bfromCharCode\b|\bfromhex\b|\[::-1\]|\.reverse\(\)|\brot_?13\b|\bunhexlify\b', re.I)
# Where makers keep code that is meant to be loaded: old install lines, plugins, scripts for a web page. The other rules still see these.
_MAKERS = re.compile(r'(?:^|\.)(?:unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|esm\.sh|skypack\.dev|deno\.land|pypa\.io|python-poetry\.org|pypi\.org|npmjs\.(?:org|com)|github\.com|github\.io'
                     r'|githubusercontent\.com|gitlab\.com|bitbucket\.org|googleapis\.com|gstatic\.com|google\.com|microsoft\.com|packagecontrol\.io|localhost|example)$', re.I)


def _where(arg, text, at):
    """How the address is given: 'hidden', 'bare', 'maker' (known, or this PC), 'open', or '' when it cannot be told."""
    if m := re.match(r'\s{0,5}(?:\{[^{}]{0,200}?\burl\s{0,3}:\s{0,3})?(' + _NAME + r')\s{0,3}(?=[,)}]|$)', arg):
        found = None
        for found in re.finditer(r'(?<![\w$.])' + re.escape(m[1]) + r'\s{0,3}=(?!=)\s{0,3}([^;\n]{1,400})', text[max(at - 20000, 0):at]):
            pass
        arg = found[1] if found else ''
    if _HIDES.search(arg):
        return 'hidden'
    if not (m := _ADDRESS.search(arg)):
        return ''
    host = m[1].rpartition('@')[2]
    return 'bare' if _IP.match(host) else 'maker' if _MAKERS.search(host) or re.match(r'[\d.]+$|\[', host) else 'open'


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


def _runs_it(text, m, run):
    """Is what this call fetches handed to a call that runs code?"""
    before = text[max(m.start() - 400, 0):m.start()]
    for x in run.finditer(before):                      # eval((await axios.get(u)).data)
        if len(_call(before, x.end())) == len(before) - x.end():
            return True
    names = set()
    if x := _SET_BEFORE.search(before[-300:]):
        names.update(_NAMES.findall(x[1]))
    inside = _call(text, m.end())
    if x := _CALLED_BACK.search(inside):
        got = _NAMES.findall(x[1] or x[2] or x[3] or '')
        names.update(got[1:] if len(got) > 1 else got)  # (error, answer, body)
    after = text[m.end():m.end() + NEAR]
    steps = sorted([(x.start(), 0, x) for x in _STEP.finditer(after)] + [(x.start(), 1, x) for x in run.finditer(after)], key=lambda x: x[:2])
    chain = True
    for _, runs, x in steps[:300]:
        if runs:
            if _uses(_call(after, x.end(), 1500) if x[0].endswith('(') else after[x.end():x.end() + 200], names):
                return True
        elif x[1]:
            if chain or names:
                names.update(_NAMES.findall(x[1]))
        elif x[2] or x[5]:
            names.add(x[2] or x[5])
        elif _uses(x[4], names):
            names.update(_NAMES.findall(x[3]))
    return False


_NODE_HERE = re.compile(r'\brequire\(\s{0,3}["\']|\(\s{0,3}require\s{0,3}[,)]|\bprocess\.(?:env|platform|argv)|\bmodule\.exports\b|\bfrom\s{1,3}["\'](?:node:|axios|node-fetch|fs|os|path|http|child)', re.I)

# The files and commands that hold the keys of a programmer
_KEYS = _p(r'\.np~~mrc\b|\.s~~sh["\'\\/, ]{1,6}id_(?:r~~sa|ed~~25519|ecdsa)|\.a~~ws["\'\\/, ]{1,6}creden~~tials|\bgh auth tok~~en\b|\.docker["\'\\/, ]{1,6}config\.json|\.kube["\'\\/, ]{1,6}config\b'
           r'|\.git-creden~~tials|\.pypirc\b|application_default_creden~~tials', re.I)
_ENV = _p(r'JSON\.stringify\(\s{0,3}(?:\{\s{0,3}(?:\.\.\.|env\s{0,3}:\s{0,3}))?process\.env\s{0,3}[,)}]|\bjson\.dumps\(\s{0,3}dict\(\s{0,3}os\.envi~~ron\s{0,3}\)', re.I)
_POST = re.compile(r'\bmethod\s{0,3}["\']?\s{0,3}[:=]\s{0,3}["\'](?:POST|PUT)["\']|\b(?:axios|got|needle|requests|httpx|superagent|request)(?:[\"\']\s{0,3}\))?\.(?:post|put)\s{0,3}\(|\burlopen\([^\n]{1,300}\bdata\s{0,3}=', re.I)


def _sends(text):
    """Are keys of a programmer read close to a call that sends something to an open address, and is what was read in it?"""
    out = []
    for pts, why, what in ((50, SENDS, _KEYS), (45, SENDS_ENV, _ENV)):
        for m in [x for _, x in zip(range(50), what.finditer(text))]:
            line = text.rfind('\n', 0, m.start()) + 1
            names = set()
            if x := re.search(r'(?<![\w$.])(' + _NAME + r')\s{0,3}=(?!=)[^;\n]{0,300}$', text[max(line, m.start() - 400):m.start()]):
                names.add(x[1])
            near = text[max(m.start() - 300, 0):m.end() + 1200]
            for p in _POST.finditer(near):
                part = near[max(p.start() - 300, 0):p.end() + 400]
                hosts = [h.rpartition('@')[2] for h in _ADDRESS.findall(part)] + re.findall(r'\bhost(?:name)?["\']?\s{0,3}:\s{0,3}["\']([\w.-]{4,100})["\']', part)
                if any(not _MAKERS.search(h) and '.' in h for h in hosts) and (_uses(part, names) or what.search(part)):
                    out.append((pts, why))
                    break
            if out and out[-1][1] == why:
                break
    return out


_JS_WORDS = [x.replace('~~', '') for x in ('ev~~al', 'Func~~tion(', 'Func~~tion (', 'Func~~tion.', 'Func~~tion[', '.run', 'Script(', '_com~~pile', '.constructor.')]
_PY_WORDS = [x.replace('~~', '') for x in ('ex~~ec', 'ev~~al', 'mar~~shal')]
_KEY_WORDS = [x.replace('~~', '') for x in ('.np~~mrc', '.s~~sh', '.a~~ws', 'gh auth', '.docker', '.kube', '.git-creden', '.pypirc', 'application_default', 'stringify(process.env', 'stringify({', 'os.envi~~ron')]


def _in_remark(text, i):
    return text[text.rfind('\n', 0, i) + 1:i].lstrip()[:2] in ('//', '* ', '/*', '# ')


def signs(ext, text):
    """[(points, reason)] for a program in one of the languages known here."""
    text = _JOINED.sub('', text[:MOST])
    until = time.monotonic() + SECONDS
    if ext in _ONE_LINE:
        got = [_where(m[1], text, m.start()) for _, m in zip(range(20), _ONE_LINE[ext].finditer(_REMARKS.sub('', text)))]
    elif ext in NODE or ext in PYTHON:
        fetch, run = (_JS_FETCH, _JS_RUN) if ext in NODE else (_PY_FETCH, _PY_RUN)
        out = _sends(text) if any(x in text for x in _KEY_WORDS) else []
        if not any(x in text for x in (_JS_WORDS if ext in NODE else _PY_WORDS)):
            return out
        got, done = [], 0
        for _, x in zip(range(CALLS), run.finditer(text)):
            start, end = max(x.start() - NEAR, done), min(x.end() + 200, len(text))
            if time.monotonic() > until:
                break
            for m in fetch.finditer(text, start, end):
                if m.start() < done or _in_remark(text, m.start()) or not _runs_it(text, m, run):
                    continue
                done = m.end()
                arg = _call(text, m.end(), 600)
                if 'getresponse' in m[0] and (y := re.search(r'HTTPS?Connection\(\s{0,3}([^)\n]{1,300})', text[max(m.start() - 2000, 0):m.start()])):
                    arg = re.sub(r'^(["\'])', r'\1https://', y[1])
                got.append(_where(arg, text, m.start()))
        if ext in NODE and got and not _NODE_HERE.search(text):
            got = []                                    # (a web page may load scripts of its own site like this)
        got = got + [('', x) for x in out]
    else:
        return []
    more = [x[1] for x in got if isinstance(x, tuple)]
    got = {x for x in got if isinstance(x, str)}
    best = [(60, HIDDEN)] if 'hidden' in got else [(60, BARE)] if 'bare' in got else [(50, OTHER)] if 'open' in got else [(20, OTHER)] if '' in got else []
    return best + more
