# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the code of a web page does to its reader: puts a command on the clipboard for them to paste (a fake "are you human" check),
or builds a file out of the page's own text and has the browser save it. Works on the text of the page alone; nothing is run and
nothing is fetched.

A page for developers does both every day: it copies "npm install x" and saves a table as .csv. So what counts is the harm in the
command or the file, and a plain command that downloads something is no reason by itself. One that the page hides first is."""
import base64
import binascii
import html
import itertools
import re
from urllib.parse import unquote

import coderules as C
import engine as E
import undisguise as U

_COPIES = re.compile(r'clipboard\.write|execcommand\s{0,5}\(\s{0,5}["\'`]copy|clipboarddata\.setdata|clipboarditem\s{0,5}\(')
_SAVES = re.compile(r'createobjecturl|mssave(?:oropen)?blob|\.download\b|setattribute\s{0,5}\(\s{0,5}["\'`]download|\sdownload(?:\s{0,5}=|[\s>])|\bsaveas\s{0,5}\(')
# (only that something hidden is run: what it is has to be read first)
_HIDES = re.compile(r'\b(?:eval|function|settimeout)\s{0,5}\(|document\.write|\.constructor\s{0,5}\(')
_DECODES = ('atob', 'base64', 'unescape', 'decodeuri', 'charcode', 'codepoint', 'frombase64', 'parseint')
_CODE = re.compile(r'<script\b[^<>]{0,2000}>([\s\S]*?)(?:</script|\Z)|\son[a-z]{3,20}\s{0,5}=\s{0,5}(?:"([^"]{1,50000})"|\'([^\']{1,50000})\')|'
                   r'["\']\s{0,5}javascript:([^"\']{1,50000})', re.I)
# Data that the page keeps in an element or an attribute for its code, and the address of a file inside the page
_VALUE = re.compile(r'(?:["\'>`]|;base64,)\s{0,20}([A-Za-z0-9+/_-]{24,}+={0,2})(?=\s{0,20}["\'<`])')
_DATA_TEXT = re.compile(r'["\']data:[\w/+.;=-]{0,80},([^"\'<>\s]{16,200000})["\']', re.I)
_NAME = re.compile(r'(?:\bdownload["\'`]?\s{0,5}[=,]\s{0,5}|new\s{1,5}file\s{0,5}\([^;\n]{1,300}?,\s{0,5}|\b(?:saveas|mssave(?:oropen)?blob)\s{0,5}\([^;\n]{1,300}?,\s{0,5})'
                   r'["\'`]([^"\'`<>\n]{0,200}\.(\w{1,8}))["\'`]', re.I)
# A command starts with the program it is for, maybe with its folder and another program in front that only opens it
_COMMAND = re.compile(r'^[\s"\'(&@]{0,10}(?:(?:conhost|start|cmd|%comspec%|forfiles|explorer|sudo)\b[^\n]{0,60}?[\s"\']{1,3})?(?:[a-z]:\\[^"\n]{0,100}\\|%\w{3,20}%\\[^"\n]{0,60})?'
                      r'(?:powershell|pwsh|cmd|mshta|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl|wscript|cscript|wmic|schtasks|reg|net|vssadmin|iwr|irm|iex|'
                      r'\$\w{1,40}\s{0,3}=|(?:invoke|start|set|add|remove|new|get|stop)-[a-z]{3,30})(?:\.exe)?\b', re.I)
_NUMBERS = re.compile(r'\[\s{0,5}((?:(?:0x[0-9a-f]{1,2}|\d{1,3})\s{0,3},\s{0,3}){60,}(?:0x[0-9a-f]{1,2}|\d{1,3}))', re.I)
# What a program, a shortcut, a disk image and an archive start with, and the same in base64
_STARTS = ((b'MZ', 'exe'), (b'L\0\0\0\x01\x14\x02\0', 'lnk'), (b'MSCF', 'cab'), (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'msi'), (b'7z\xbc\xaf\x27\x1c', '7z'),
           (b'Rar!\x1a\x07', 'rar'), (b'PK\x03\x04', 'zip'))
_KEYS = E._WIN_R + '|' + E._WIN_X + '|' + E._CTRL_V
_CHECK = (E.Near(_KEYS, (800, 'any'), E._HUMAN), E.Near(E._HUMAN, (800, 'any'), _KEYS))
_PASTE_KEYS = _KEYS + r'|\bstrg\s{0,5}\+\s{0,5}v\b'
# A file of a megabyte and more, written out in the code. (Only from its first letter on: tried at each one, a shorter run takes minutes.)
_LONG = re.compile(r'(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{1000000,}+')
_LAST = 1 << 21                                                         # letters of code, values and files looked at
_ESCAPED = {'as character codes', 'percent signs', 'cut into pieces'}   # how an ordinary tool writes the text of a page
HIDDEN = 'the page puts a hidden command on your clipboard for you to paste'
HUMAN = 'the page pretends to check that you are human and copies a command for you to paste'
BUILDS = 'builds a script and has the browser save it'
BUILT = 'HTML smuggling: builds a file from hidden data and makes the browser save it'


# What only a shell or a program can do, not the code of a page in a browser
SHELL_ACTS = {E.SCRIPT_RULES[i][1] for i in (0, 2, 3, 4, 5, 9, 13, 14, 15)} | {E.DOWNLOAD_AND_STARTS[1], E.TOOLS_EVERYDAY[1]}
_A_PAGE = re.compile(r'<(?:!doctype\s{1,5}html|html|head|body)\b')
_NOT_SHOWN = {E.SCRIPT_RULES[1][1], E.HIDDEN_ENCODED, HUMAN, BUILT}
_TOLD = {E.SCRIPT_RULES[1][1], 'builds and runs code on the fly'}       # (words of the command that an article shows)
_ABOUT = re.compile(r'\b(clickfix|filefix|phishing|malware|attackers?|threat actors?|scam(?:mer)?s?|fraud|victims?|infostealers?|cybercriminals?|social engineering|betrüger|schadsoftware|hameçonnage|estafadores)\b')
# (speed only: all that _ABOUT can find)
_ABOUT_WORDS = ('clickfix', 'filefix', 'phishing', 'malware', 'attacker', 'attackers', 'threat actor', 'threat actors', 'scam', 'scams', 'scammer', 'scammers', 'fraud', 'victim',
                'victims', 'infostealer', 'infostealers', 'cybercriminal', 'cybercriminals', 'social engineering', 'betrüger', 'schadsoftware', 'hameçonnage', 'estafadores')
_FOLDED = '\u0130\u0131\u017f\u212a'                                    # letters that re.I takes for an i, s or k, and lower() does not
_MOST_PLACES = 20_000
_NEW_FILE, _ON = re.compile(r'new\s{1,5}file'), re.compile(r'on[a-z]{3,20}\s{0,5}=')


def _from(rx, text, places):
    """What rx.finditer(text) finds, for a pattern whose matches can only start at one of these places. (Where there are very many of
    them, finditer itself is asked: a list of millions of places would save nothing.)"""
    at = list(itertools.islice(places, _MOST_PLACES + 1))
    if len(at) > _MOST_PLACES:
        yield from rx.finditer(text)
        return
    end = 0
    for i in sorted(at):
        if i >= end and (m := rx.match(text, i)):
            end = m.end()
            yield m


def _each(low, word):
    i = low.find(word)
    while i >= 0:
        yield i
        i = low.find(word, i + 1)


def _same_places(text, low):
    """Does each letter stand at the same place in the text and in its copy in lower case, and can the copy be searched instead?"""
    return len(low) == len(text) and not any(x in text for x in _FOLDED)


def _named(text):
    """_NAME.finditer(text), looked for only where the words stand that it can start with (speed only)."""
    low = text.lower()
    if not _same_places(text, low):
        return _NAME.finditer(text)
    return _from(_NAME, text, itertools.chain((i for x in ('download', 'saveas', 'mssave') for i in _each(low, x)), (m.start() for m in _NEW_FILE.finditer(low))))


def _code_places(low):
    yield from _each(low, '<script')
    for m in _ON.finditer(low):
        if m.start() and low[m.start() - 1].isspace():
            yield m.start() - 1
    for i in _each(low, 'javascript:'):
        at = i
        while at and i - at < 5 and low[at - 1].isspace():
            at -= 1
        if at and low[at - 1] in '"\'':
            yield at - 1


def _code_of(text, low):
    """The same for _CODE: a script, what a tag does on an event, and an address that is code."""
    return _from(_CODE, text, _code_places(low)) if _same_places(text, low) else _CODE.finditer(text)


def _file_kind(b):
    for start, kind in _STARTS:
        if b.startswith(start):
            return kind
    return 'iso' if b[0x8001:0x8006] == b'CD001' else ''


def _files(values):
    """[(kind, bytes)] of the programs, shortcuts, images and archives in the data of a page."""
    out, seen = [], set()
    for v in values:
        try:
            if isinstance(v, bytes):
                b = v
            else:
                v = v.rstrip('=').replace('-', '+').replace('_', '/')
                if len(v) < 60 or not v.isascii() or len(v) % 4 == 1 or not (_file_kind(base64.b64decode(v[:88][:len(v[:88]) // 4 * 4])) or len(v) > 45_000):
                    continue
                b = base64.b64decode(v + '=' * (-len(v) % 4))
        except (ValueError, binascii.Error):
            continue
        kind = _file_kind(b)
        if kind == 'exe' and b'PE\0\0' not in b[:8192]:                 # two letters are soon there by chance
            continue
        if kind and hash(b) not in seen:
            seen.add(hash(b))
            out.append((kind, b))
            if len(out) >= 20:
                break
    return out


def _list_of_bytes(m):
    try:
        return bytes(int(x, 0) for x in re.split(r'\s*,\s*', m[1].strip()))
    except ValueError:                                                  # 05, 300
        return b''


def _rate(x, ext, ctx, hidden, how=''):
    """The reasons in one command or script. Plain ones that only fetch something or start with Windows are everyday; so is a text
    that a tool wrote with escapes in it."""
    r = E.new_result('')
    if ext:
        E.rate_code(r, x, ext, ctx)
        for y in C.handed('a.' + ext, x):
            E.rate_code(r, y, '', ctx)
        E.hidden_code(r, x, ext, ctx)
    else:
        E.analyze_command(r, x)
        E.rate_code(r, x, '', ctx)
        E.hidden_code(r, x, 'ps1', ctx)
    C.once(r)
    everyday = not hidden or set(how.split(', ')) <= _ESCAPED
    known = C.SERIOUS | set(C.SINGLE) - C.EVERYDAY if everyday else None
    return [x for x in r['reasons'] if x[0] > 0 and (known is None or x[1] in known)]


_NOT_SEEN = re.compile(r'<(\w{1,20})\b[^<>]{0,1000}?(?:\bdisplay\s{0,3}:\s{0,3}none|\bvisibility\s{0,3}:\s{0,3}hidden|\bopacity\s{0,3}:\s{0,3}0(?![.\d]*[1-9])|'
                    r'\bfont-size\s{0,3}:\s{0,3}[0-3](?:\.\d{1,9})?(?:px|pt)|\shidden(?=[\s>=]))[^<>]{0,1000}>', re.I)


def _visible(text):
    """The page without the parts that its own tags hide: words that nobody sees do not make an article."""
    out, at = [], 0
    while m := _NOT_SEEN.search(text, at):
        out.append(text[at:m.start()])
        at = text.find('</' + m[1], m.end())
        if at < 0:
            return ''.join(out)
    return ''.join(out) + text[at:]


def about_the_trick(shown):
    """Is this a long text that explains the trick instead of playing it? It calls it by what it is, several times over. (A page that
    copies something with its own code is never asked.)"""
    return len(shown) >= 2500 and sum(x in shown for x in _ABOUT_WORDS) >= 4 and len(set(_ABOUT.findall(shown))) >= 4


A_BOOK = 50_000                                                          # letters that a page shows: no lure is that long
_BESIDE = 5_000


def _asks_to_paste(shown):
    """Does the page name the keys to paste with, where it also shows a command? In a whole manual on one page the two have nothing
    to do with each other if they are chapters apart. On a page of ordinary length the keys alone are enough."""
    if not E.rule_hit(_PASTE_KEYS, shown):
        return False
    spots = list(itertools.islice(re.finditer(_PASTE_KEYS, shown), 201)) if len(shown) >= A_BOOK else []
    if not 0 < len(spots) <= 200:
        return True
    acts = [rx for _, why, rx in E.SCRIPT_RULES if why in SHELL_ACTS]
    return any(E.rule_hit(rx, part) for m in spots for part in [shown[max(0, m.start() - _BESIDE):m.end() + _BESIDE]] for rx in acts)


def only_shown(r, text, shown=None):
    """Takes back what the general rules say about a command that a page only shows, as every install guide does: a browser cannot run
    it. Not when anything hands it to somebody: the code copies or saves it, uses the script host of Windows, the command itself is
    hidden, or the page names the keys to paste with (those are the same words in every language). text: in lower case. shown: its
    E.shown_text, for a caller that has it."""
    why = {x[1] for x in r['reasons']}
    encoded = E.SCRIPT_RULES[1][1]
    # (what takes no time is asked first: most pages and pictures end here)
    if not _A_PAGE.search(text) or why & (_NOT_SHOWN - {encoded}) or any(x.startswith((HIDDEN, BUILDS)) for x in why) or E.present(E._SCRIPT_HOST, text) or 'vbscript' in text:
        return
    shown = E.shown_text(text) if shown is None else shown
    trick, article = E.SCRIPT_RULES[12][1] in why, not E.present(_COPIES, text) and about_the_trick(shown) and about_the_trick(E.shown_text(_visible(text)))
    if encoded in why and not article:                                  # (in an article it is the command it shows, word for word)
        return
    if trick and article:
        r['reasons'][:] = [(12, *x[1:]) if x[1] == E.SCRIPT_RULES[12][1] else x for x in r['reasons']]
    elif trick or _asks_to_paste(shown):
        return
    if any(m[2] in E.SCRIPT | E.EXEC for m in itertools.islice(_named(text), 50)):
        return
    r['reasons'][:] = [x for x in r['reasons'] if x[1] not in SHELL_ACTS and not (article and x[1] in _TOLD)]
    r['only_shown'] = True                                              # (for the YARA rules that say the same)


def analyze(r, text, name, ctx=None, depth=0):
    """Adds what the code of this page copies or saves to its result. text: with its capitals."""
    low = text.lower()
    copies, saves = E.present(_COPIES, low), E.present(_SAVES, low)
    decodes = any(x in low for x in _DECODES)
    if not copies and not saves and not (decodes and E.present(_HIDES, low)):
        return
    ctx = ctx or E.new_ctx()
    until = ctx['deadline']
    parts = [m[1] or html.unescape(m[2] or m[3] or m[4] or '') for m in _code_of(text, low)]
    # (a large file is looked for in `values`. In the code it would push what comes after it past the limit)
    code = '\n'.join(_LONG.sub(lambda m: m[0][:20], x) for x in parts if x.strip())[:_LAST]
    values = [m[1] for m in itertools.islice(_VALUE.finditer(text), 3000)]
    hidden = U.layers(code, 'js', until)
    if decodes or saves:
        left = _LAST
        for v in dict.fromkeys(values):
            if len(v) <= min(left, 300_000) and v not in code:
                left -= len(v)
                hidden += U.layers('"' + v + '"', 'js', until)
            if E.out_of_time(ctx):
                break
    hidden += [('percent signs', unquote(html.unescape(m[1]), errors='replace')) for m in itertools.islice(_DATA_TEXT.finditer(text) if 'data:' in low else (), 50)]
    inner = '\n'.join(x for _, x in hidden).lower()                     # (code that was hidden itself can do the copying)
    copies, saves = copies or E.present(_COPIES, inner), saves or E.present(_SAVES, inner)
    if not copies and not saves:
        return
    plain = [(('', x)) for x, _ in U.strings(code, 'js') if 16 <= len(x) <= 200_000]
    for how, x in hidden[:]:
        hidden += [(how, y) for y, _ in U.strings(x, 'js') if len(y) >= 16] if len(hidden) < 2000 else []
    if copies:
        _copied(r, low + inner, code.lower(), plain, hidden, ctx)
        if not saves and E.SCRIPT_RULES[12][1] in {x[1] for x in r['reasons']} and not any(x[1] == HUMAN or x[1].startswith(HIDDEN) for x in r['reasons']) and _ordinary(r, low, code.lower()):
            r['reasons'][:] = [x for x in r['reasons'] if x[1] != E.SCRIPT_RULES[12][1]]
    if saves:
        _saved(r, text, code, values, plain, hidden, ctx, depth)


def _ordinary(r, low, code):
    """Is everything this page copies written out in its code, and harmless: a word, or a command that fetches a program from its
    maker's own address, as install guides have it? low, code: the page and its code, in lower case."""
    shown = E.shown_text(low)
    if _HIDES.search(code) or any(x in code for x in _DECODES) or re.search(E._HUMAN, shown):
        return False
    if E.rule_hit(_PASTE_KEYS, shown) and any(x[1] in SHELL_ACTS for x in r['reasons']):
        return False
    sets = {}
    for m in itertools.islice(_SET.finditer(code), 5000):
        sets.setdefault(m[1], []).append(m[2])
    for k, at in enumerate(_COPIES.finditer(code)):
        if k >= 2000:                                                   # (who copies that many things?)
            return False
        m = _COPY_THIS.match(code, at.start())
        said = [m[1]] if m and m[1] else sets.get(m[2], []) if m else []
        if len(said) != 1 or '${' in said[0]:
            return False
        x = said[0][1:-1]
        if (E.present(_SHELL, x) or '://' in x or '\\\\' in x) and not E.makers_own_download(x):
            return False
    return _COPIES.search(code) is not None


def _copied(r, low, code, plain, hidden, ctx):
    found, how_hidden = [], {}
    commands = [(bool(how), how, x) for how, x in dict.fromkeys(hidden + plain) if len(x) < 100_000 and _COMMAND.match(x)]
    lure = E.SCRIPT_RULES[12][1] in {x[1] for x in r['reasons']}
    todo = [x for x in commands if x[0] or lure]
    todo.sort(key=lambda x: not ('://' in x[2] or E.present(_SHELL, x[2].lower())))     # (those that can do the most first: many small ones hide none)
    for k, (is_hidden, how, x) in enumerate(todo):
        if k >= 300 or E.out_of_time(ctx):
            E.incomplete(r, 'not all of the commands in this page were checked (too many)')
            break
        why = _rate(x, '', ctx, is_hidden, how)
        found += why
        if why and is_hidden:
            how_hidden[how] = None
    for pts, why, _ in found:
        E.add(r, pts, why)
    if how_hidden and sum(x[0] for x in found) >= 10:
        E.add(r, 20, f'{HIDDEN} ({"; ".join(list(how_hidden)[:2])})')
    # The words of a fake check, the keys to press, and a command for a shell that this page copies. (An article about the trick can
    # have such a command in its text, but not next to the code that copies.)
    places = [m.start() for m in itertools.islice(_COPIES.finditer(code), 200)]
    if any(E.present(_SHELL, x.lower()) and (is_hidden or any(x[:80].lower() in code[max(at - 3000, 0):at + 3000] for at in places))
           for is_hidden, _, x in commands) and E.rule_hit(_CHECK, E.shown_text(low)):
        E.add(r, 25, HUMAN)
    C.once(r)


_LITERAL = r'"(?:[^"\\\n]|\\.){0,2000}+"|\'(?:[^\'\\\n]|\\.){0,2000}+\'|`[^`\\]{0,2000}+`'
_COPY_THIS = re.compile(r'clipboard\.writetext\s{0,3}\(\s{0,5}(?:(' + _LITERAL + r')|([a-z_$][\w$]{0,40}))\s{0,5}\)')
_SET = re.compile(r'(?<![\w$.])([a-z_$][\w$]{0,40})\s{0,5}=\s{0,5}(' + _LITERAL + r')(?!\s{0,5}[+.])')
_SHELL = re.compile(r'powershell|pwsh|mshta|\bcmd\b|msiexec|rundll32|\bcurl\b|\biex\b')


def _saved(r, text, code, values, plain, hidden, ctx, depth):
    names = dict.fromkeys((m[1], m[2].lower()) for m in itertools.islice(_named(text + '\n' + '\n'.join(x for _, x in hidden)[:_LAST]), 50))
    scripts = {ext: name for name, ext in names if ext in E.SCRIPT}
    found = []
    for ext, name in list(scripts.items())[:4]:
        n = len(found)
        texts = sorted(dict.fromkeys(hidden + plain), key=lambda x: not ('://' in x[1] or E.present(_SHELL, x[1].lower())))
        for how, x in texts[:300]:
            if E.out_of_time(ctx):
                break
            found += _rate(x, ext, ctx, bool(how), how)
        if len(found) > n:
            E.add(r, 20, f'{BUILDS} ("{name[-60:]}")')
    for pts, why, _ in found:
        E.add(r, pts, why)
    C.once(r)
    whole = [x for _, x in plain if len(x) >= 60 and ' ' not in x[:80]] + [x for _, x in hidden if len(x) >= 60 and ' ' not in x[:80]] + values
    whole += [b for m in itertools.islice(_NUMBERS.finditer(code), 20) if (b := _list_of_bytes(m))]
    members = []
    for kind, b in _files(dict.fromkeys(whole)):
        if E.ctx_expired(ctx):
            E.incomplete(r, 'not all of the files that this page builds were checked (time or size limit)')
            break
        name = next((n for n, _ in names), 'download.' + kind)
        ctx['budget'] -= len(b)
        sub = E.new_result(f'{r["path"]}!{name}', len(b))
        E.listed_hash(sub, b)
        E.analyze_blob(sub, name, b, ctx, depth + 1, size=len(b))
        E.finalize(sub)
        members.append(sub)
        # (an empty document or a template in a page is a .zip or an old Office file as well)
        if kind in ('exe', 'lnk', 'iso', 'cab') or sub['score'] >= 20 or kind in ('7z', 'rar') or kind == 'msi' and name.lower().endswith(('.msi', '.msp')):
            E.add(r, 35, BUILT)
    if members:
        E.merge_members(r, members)
