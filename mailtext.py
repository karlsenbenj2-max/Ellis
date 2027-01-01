# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the text of a saved mail says about itself: links that show one address and open another, and senders that are not who they say.

Honest mails are full of half of this: a shop's links go through a counting service, a mailing list writes its own address behind a member's name.
So only a lie about a well known brand counts, or a link to a bare number. Nothing is opened or asked on the internet."""
import html
import re
from email.utils import parseaddr

import loginpage as L

LINK = 'mail with a link that shows the address of %s but opens another website'
NUMBER = 'mail with a link that shows a website but opens a bare address on the internet'
SENDER = 'mail that says it is from %s but was sent from another address'
FAILED = 'mail in the name of %s that failed the check of its sender'
LOGIN = 'mail that brings its own login page'
MOST = 2 * 2 ** 20
_LINK = re.compile(r'<a\b([^<>]{1,6000})>((?:(?!</?a\b)[\s\S]){1,2000})</a', re.I)
_HREF = re.compile(r'\bhref\s{0,5}=\s{0,5}(?:"([^"]{1,5000})"|\'([^\']{1,5000})\'|([^\s"\'>]{1,5000}))', re.I)
_TAGS = re.compile(r'<[^<>]{0,3000}>')
_SHOWN = re.compile(r'(?:https?://)?((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24})(?:[/?#:][^\s]{0,1000})?', re.I)
_FREE = {'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'yahoo.com', 'aol.com', 'gmx.de', 'gmx.net', 'gmx.com', 'web.de', 'mail.com', 'mail.ru', 'yandex.ru',
         'yandex.com', 'proton.me', 'protonmail.com', 'icloud.com', 'zoho.com', 'tutanota.com', '163.com', 'qq.com'}
_BY_A_LIST = re.compile(r'\bvia\b|googlegroups|\blists?\b|\bgroups?\b', re.I)
_MAIL = re.compile(r'[\w.+-]{1,64}@((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24})', re.I)
# A page is worth the full check when it has something of this; the text of most mails has nothing
ACTS = re.compile(r'<(?:form|input|script|svg)\b|\bsearch-ms:|\bms-\w{3,20}:|\bfile:/|(?:win(?:dows)?|\u229e)[^<>\n]{0,40}\+\s{0,5}[rx]\b|\bctrl\s{0,5}\+\s{0,5}v\b|power' r'shell|\bms' r'hta\b|'
                  r'data:text/html', re.I)


def _belongs(host, hosts):
    return any(host == x or host.endswith('.' + x) for x in hosts)


def _brand_of(host):
    return next((b for b in L._BRANDS if _belongs(host, b[2])), None)


def _acts_as(host, brand):
    """paypal.com.example.net, paypal-com.example: the whole address of the brand inside one of somebody else. (Its name alone says little:
    some brands send their mails from an address like paypal-communication.com.)"""
    return any(re.search(r'(?:^|[.-])' + re.escape(x).replace(r'\.', '[.-]') + r'[.-]', host) for x in brand[2])


def _like(host, brand):
    return any(x.split('.')[0] in host for x in brand[2])


def links(page):
    """[(points, reason)] for links whose text lies."""
    import coderules as C
    out = {}
    for _, m in zip(range(50_000), _LINK.finditer(page[:MOST])):
        href = _HREF.search(m[1])
        shown = re.sub(r'[\s\u200b-\u200f\u00ad]+', ' ', html.unescape(_TAGS.sub('', m[2]))).strip()
        shown = _SHOWN.fullmatch(shown)
        if not href or not shown:
            continue
        host, said = L._host(html.unescape(href[1] or href[2] or href[3]).strip()), shown[1].lower()
        if not host or '.' not in host or L._base(host) == L._base(said):
            continue
        number, brand = re.fullmatch(C.PUBLIC_IP, host), _brand_of(said)
        if brand and not _belongs(host, brand[2]) and (number or host.startswith('xn--') or '.xn--' in host or _acts_as(host, brand)):
            out[LINK % brand[0]] = 45
        elif number:
            out[NUMBER] = 25
    return [(n, why) for why, n in out.items()]


def sender(msg):
    """[(points, reason)] for a sender that is not who it says. msg: what Python made of the mail (only its head is read)."""
    try:
        name, address = parseaddr(str(msg.get('From') or ''))
        name = _decoded(name)
        checks = str(msg.get('Authentication-Results') or '')[:5000]
        by_list = msg.get('List-Id') or msg.get('List-Post')
    except Exception:                                    # a head that Python cannot read says nothing
        return []
    host = address.rpartition('@')[2].lower().strip(' .>')
    if '.' not in host or not L._outside(host):
        return []
    said = _MAIL.search(name)
    if said and not by_list and not _BY_A_LIST.search(name):
        brand = _brand_of(said[1].lower())
        if brand and not _belongs(host, brand[2]) and said[1].lower() not in _FREE and (_acts_as(host, brand) or not _like(host, brand)):
            return [(45, SENDER % brand[0])]
    if host in _FREE:
        brand = next((b for b in L._BRANDS if re.match(r'\W{0,3}(?:the\s)?(?:' + b[1].pattern + r')', name, re.I) and host not in b[2]), None)
        if brand and re.search(r'\b(?:support|security|service|team|billing|account|admin|help|alert|notification|verif\w+|no-?reply)\b', name, re.I):
            return [(25, SENDER % brand[0])]
    brand = _brand_of(host)
    if brand and host not in _FREE and not by_list and re.search(r'\bdmarc\s{0,3}=\s{0,3}fail\b', checks, re.I):
        return [(25, FAILED % brand[0])]
    return []


def _decoded(name):
    from email.header import decode_header
    out = ''
    for part, code in decode_header(name):
        try:
            out += part.decode(code or 'latin1', 'replace') if isinstance(part, bytes) else part
        except LookupError:
            out += part.decode('latin1')
    return out


def page(texts):
    """The text of the mail as one page for the rules for pages, or b'' when nothing in it does anything."""
    found = [x[:MOST] for x in texts if ACTS.search(x[:MOST])]
    return '\n'.join(found).encode('utf-8', 'replace')
