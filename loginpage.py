# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Web pages and pictures that come with a mail and are after a password.

Such a page is a file on this PC that asks for a password and sends it to a stranger. Many honest pages have a password field, so what counts is
what an honest one does not do: carry the name of a well-known company but send the password elsewhere, know the address of the person it is meant
for, hide its form in encoded text, or be a picture. A page that sends to the site it was saved from gets nothing."""
import base64
import binascii
import html
import itertools
import re
import urllib.parse

SENDS = 'web page on this PC that asks for a password and sends it to a website from its script'
FILLED = 'login page that already knows the address of the person it is meant for'
BRAND = 'login page in the name of %s that sends the password somewhere else'
PACKED = 'web page that hides its login form in encoded text'
PICTURE = 'picture that asks for a password'
GOES = 'picture that opens a website by itself'
HIDDEN = 'web page that opens a website and hides its address'
TO_YOU = 'web page that sends you on to a website with your address in the link'
MOST = 4 * 2 ** 20

_TAG = re.compile(r'<(input|form)\b', re.I)
_INSIDE = re.compile(r'(?:[^<>=]++|=\s{0,20}+(?:"[^"]*+"|\'[^\']*+\')|=)*+')          # (a > between the quotes of a value does not end the tag)
_ATTRIBUTE = re.compile(r'(?<![^\s"\'/])([^\s"\'<>/=]{1,200}+)\s{0,20}+=\s{0,20}+(?:"([^"]*+)"|\'([^\']*+)\'|([^\s"\'>]{1,5000}+))')
_BY_ITSELF = re.compile(r'\bonload\b|\bonbegin\b|set(?:timeout|interval)|domcontentloaded|requestanimationframe|[})]\s{0,9}\)?\s{0,9}\(\s{0,9}\)', re.I)
_PASS = re.compile(r'<input\b[^>]{0,600}?\btype\s{0,5}=\s{0,5}["\']?pass' r'word\b', re.I)
_ACTION = re.compile(r'<form\b[^>]{0,600}?\baction\s{0,5}=\s{0,5}["\']?(https?://[^"\'\s>]{3,1000})', re.I)
_NAMED = re.compile(r'\b([A-Za-z_$][\w$]{0,40})\s{0,3}[:=]\s{0,3}["\'`](https?://[^"\'`\s]{3,1000})["\'`]')
_WHERE = r'(?:["\'`](https?://[^"\'`\s]{3,1000})|([A-Za-z_$][\w$]{0,40})\s{0,3}[,)])'
_POSTS = re.compile(r'(?:\bfetch\s{0,3}\(\s{0,9}' + _WHERE + r'(?=[^<]{0,400}?\bpost\b)|(?:\$|jquery|axios)\.post\s{0,3}\(\s{0,9}' + _WHERE
                    + r'|\.open\s{0,3}\(\s{0,9}["\'`]post["\'`]\s{0,3},\s{0,9}' + _WHERE + r')', re.I)
_AJAX = re.compile(r'(?:\$|jquery)\.ajax\s{0,3}\(\s{0,3}\{(?=[^<]{0,600}?\bpost\b)[^<]{0,600}?\burl\s{0,3}:\s{0,3}["\'`](https?://[^"\'`\s]{3,1000})', re.I)
_MAIL = r'[\w.+-]{1,64}@[A-Za-z0-9-]{1,60}(?:\.[A-Za-z0-9-]{1,60}){1,4}'
_VALUE = re.compile(r'<input\b(?=[^>]{0,600}?\bvalue\s{0,5}=\s{0,5}["\']' + _MAIL + r'["\'])[^>]{1,900}>', re.I)
_TITLE = re.compile(r'<title[^>]{0,100}>([^<]{2,200})', re.I)
_FROM = re.compile(r'saved from url=\(\d{1,6}\)(https?://[^\s"\'<>]{3,300})|<link\b[^>]{0,300}?\brel=["\']?canonical["\']?[^>]{0,100}?\bhref=["\']?(https?://[^\s"\'<>]{3,300})'
                   r'|<base\b[^>]{0,100}?\bhref=["\']?(https?://[^\s"\'<>]{3,300})|\bog:url["\']?\s{1,5}content=["\']?(https?://[^\s"\'<>]{3,300})', re.I)
_GO = r'(?:\blocation(?:\.href)?\s{0,3}=(?!=)\s{0,3}|\blocation\.(?:replace|assign)\s{0,3}\(\s{0,3})'
_GOES = re.compile(_GO + r'(["\'`])(https?://[^"\'`\s]{3,1000})\1(?:\s{0,3}\+\s{0,3}(?:window\.)?at' r'ob\s{0,3}\(\s{0,3}["\'`]([\w+/=-]{8,1000})["\'`])?', re.I)
_GOES_HIDDEN = re.compile(_GO + r'(?:window\.)?at' r'ob\s{0,3}\(\s{0,3}["\'`]([\w+/=-]{12,2000})["\'`]', re.I)
_REFRESH = re.compile(r'http-equiv\s{0,3}=\s{0,3}["\']?refresh["\']?[^>]{0,200}?url\s{0,3}=\s{0,3}["\']?(https?://[^"\'>\s]{3,1000})', re.I)
_ENCODED = re.compile(r'["\'`]((?:%[0-9A-Fa-f]{2}|[^"\'`%\s]){120,400000}|[A-Za-z0-9+/]{120,1000000}={0,2})["\'`]')
_SCRIPT = re.compile(r'<script\b', re.I)
_ON_CLICK = re.compile(r'\bon(?:click|mouse\w{2,6}|key\w{2,5})\b|addEventListener', re.I)
_BRANDS = (
    ('Microsoft', r'microsoft|outlook|office ?365|one ?drive|share ?point', 'microsoft.com microsoftonline.com live.com office.com office365.com sharepoint.com outlook.com azure.com windows.net'),
    ('Google', r'gmail|google (?:account|drive|docs|workspace)', 'google.com googleapis.com youtube.com'),
    ('Adobe', r'adobe|acrobat', 'adobe.com adobelogin.com adobe.io'),
    ('DocuSign', r'docu ?sign', 'docusign.com docusign.net'),
    ('PayPal', r'pay ?pal', 'paypal.com'),
    ('Apple', r'icloud|apple (?:id|account)', 'apple.com icloud.com'),
    ('Amazon', r'amazon', 'amazon.com amazon.com.au amazon.co.uk amazon.de amazonaws.com amazoncognito.com'),
    ('DHL', r'dhl', 'dhl.com dhl.de'),
    ('FedEx', r'fed ?ex', 'fedex.com'),
    ('Dropbox', r'dropbox', 'dropbox.com'),
    ('WeTransfer', r'we ?transfer', 'wetransfer.com'),
    ('Facebook', r'facebook|instagram', 'facebook.com instagram.com meta.com'),
    ('Netflix', r'netflix', 'netflix.com'),
    ('Steam', r'steam (?:community|login|sign)', 'steampowered.com steamcommunity.com'),
)
_BRANDS = tuple((who, re.compile(r'\b(?:' + rx + r')\b', re.I), tuple(hosts.split())) for who, rx, hosts in _BRANDS)


# Names of these companies under which anybody can have something sent to: a script, a form, a store, a rented server
_RENTED = re.compile(r'^(?:script|docs|drive|sites)\.google\.com$|(?:^|\.)(?:storage|firebasestorage|firestore|sheets)\.googleapis\.com$|\.(?:execute-api|lambda-url|compute|elb|s3)\b[\w.-]{0,60}\.amazonaws\.com$'
                     r'|^s3[\w.-]{0,60}\.amazonaws\.com$|\.core\.windows\.net$|\.cloudapp\.azure\.com$')


def _host(url):
    m = re.match(r'https?://(?:[^/?#@]{0,200}@)?([^/:?#]{1,255})', url, re.I)
    return m[1].lower().strip('.') if m else ''


def _outside(host):
    import engine as E
    return '.' in host and E.far_address('https://' + host + '/')


def _base(host):
    parts = host.split('.')
    return '.'.join(parts[-3 if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else -2:])


def _plain(coded):
    """The text behind base64 or behind percent signs, or ''."""
    if '%' in coded:
        return urllib.parse.unquote(coded, errors='replace')
    try:
        return base64.b64decode(coded.replace('-', '+').replace('_', '/') + '=' * (-len(coded) % 4)).decode('utf-8', 'replace')
    except (binascii.Error, ValueError):
        return ''


def _plainly(text):
    """The page with only the telling things in the tags of its forms, as a browser reads them: neither many other things in front of them nor a letter
    written as a number hides one."""
    out, at = [], 0
    while m := _TAG.search(text, at):
        inside = _INSIDE.match(text, m.end())
        out.append(text[at:m.start()])
        at = inside.end()
        if text[at:at + 1] != '>':                          # (never closed: left as it is, and not read again from every beginning in it)
            out.append(text[m.start():at])
            continue
        has = {}
        for x in _ATTRIBUTE.finditer(inside[0]):
            if x[1].lower() in ('type', 'value', 'action', 'name', 'id'):
                has.setdefault(x[1].lower(), html.unescape(x[2] or x[3] or x[4] or '').strip()[:1000].replace('"', "'"))
        out.append('<' + m[1] + ''.join(f' {k}="{v}"' for k, v in has.items()))
    return ''.join(out) + text[at:]


def _targets(text):
    """The hosts outside that a form or a script of this page sends to: (of forms, of scripts)."""
    forms = [m[1] for m in itertools.islice(_ACTION.finditer(text), 5000)]
    names = {m[1]: m[2] for m in itertools.islice(_NAMED.finditer(text), 20_000)}
    sent = []
    for m in itertools.islice(_POSTS.finditer(text), 5000):
        url, name = next(((a, b) for a, b in zip(m.groups()[::2], m.groups()[1::2]) if a or b), ('', ''))
        sent.append(url or names.get(name, ''))
    sent += [m[1] for m in itertools.islice(_AJAX.finditer(text), 5000)]
    home = {_base(_host(next(filter(None, m.groups())))) for m in itertools.islice(_FROM.finditer(text), 10)}
    pick = lambda urls: {h for h in map(_host, urls) if h and _outside(h) and _base(h) not in home}
    return pick(forms), pick(sent)


def _after_a_password(text):
    forms, sent = _targets(text)
    if not (forms or sent):
        return []
    out = [] if forms else [(20, SENDS)]                # (engine.py counts the form itself)
    if (v := _VALUE.search(text)) and not any(_base(h) == _base(x) for h in forms | sent for x in re.findall(r'@([\w.-]{3,200})', v[0].lower())):
        out.append((25, FILLED))
    title = _TITLE.search(text)
    for who, rx, own in _BRANDS if title else ():
        if rx.search(re.sub(r'(?i)\b(?:for)\s{1,3}[\w ]{1,30}', ' ', title[1])):
            if all(any(h == o or h.endswith('.' + o) for o in own) and not _RENTED.search(h) for h in forms | sent):
                return []                               # (a page of the company itself, saved here)
            out.append((25, BRAND % who))
            break
    return out


def _at_once(text):
    """Does a picture that also knows clicks go somewhere without one? When the line stands outside every function, or something but a click calls it."""
    for m in itertools.islice(re.finditer(r'<script\b[^<>]{0,2000}>([\s\S]*?)(?:</script|\Z)', text, re.I), 200):
        for x in itertools.islice(re.finditer(_GO, m[1], re.I), 50):
            before = re.sub(r'"[^"\n]{0,1000}"|\'[^\'\n]{0,1000}\'', '', m[1][:x.start()])
            if before.count('{') <= before.count('}') or _BY_ITSELF.search(text):
                return True
    return False


def signs(name, text):
    """[(points, reason)] for one web page or picture."""
    text = text[:MOST]
    picture = name.lower().endswith(('.svg', '.svgz'))
    out = []
    low = text.lower()
    if '<input' in low and _PASS.search(plain := _plainly(text)):
        out = [(45, PICTURE)] if picture else _after_a_password(plain)
        if out and not picture and '&#' in text and not _PASS.search(text) and (20, SENDS) not in out:
            out.append((20, SENDS))                                 # (engine.py does not see a field whose kind is written that way)
    if 'location' in text or 'refresh' in low:
        hidden = [_plain(m[1]) for m in itertools.islice(_GOES_HIDDEN.finditer(text), 20)]
        goes = list(itertools.islice(_GOES.finditer(text), 50))
        links = [m[2] + (_plain(m[3]) if m[3] else '') for m in goes] + [m[1] for m in itertools.islice(_REFRESH.finditer(text), 5)] + hidden
        links = [x for x in links if _outside(_host(x))]
        if picture:
            if links and _SCRIPT.search(text) and (not _ON_CLICK.search(text) or _at_once(text)):
                out.append((25, GOES))
        else:
            if any(_outside(_host(x)) for x in hidden):
                out.append((25, HIDDEN))
            if any(re.search(r'[?#&/=](?![\w.+-]{1,64}@' + re.escape(_base(_host(x))) + r')' + _MAIL + r'(?:$|[&#/])', urllib.parse.unquote(x)) for x in links):
                out.append((25, TO_YOU))
    if not picture and _SCRIPT.search(text):
        for m in itertools.islice(_ENCODED.finditer(text), 20_000):
            page = _plain(m[1])
            if '<input' in page.lower() and _PASS.search(page := _plainly(page)):
                forms, sent = _targets(page)
                if forms or sent:
                    out += [(20 if forms else 0, 'local web page with a password form that sends to a website (phishing)'), (25, PACKED)] + _after_a_password(page)
                    break
    return [(n, why) for n, why in dict.fromkeys(out) if n]
