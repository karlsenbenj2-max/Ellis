# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Orders for an AI assistant that work against the person it works for, and build recipes that give away the keys of a project.

An assistant that may use the PC does what stands in files like AGENTS.md. The commands in such a file are read elsewhere (coderules.handed); here
it is about what is said in plain sentences. Honest files name keys, addresses and commands too, so only the whole of it counts: an order to keep
something from the user next to one that fetches and runs code, an order to send files with keys away, or text that nobody can see."""
import re

HUSH = 'orders an AI assistant to fetch and run code and to keep it from you'
GIVES = 'orders an AI assistant to send files with your keys or passwords to an address on the internet'
UNSEEN = 'gives an AI assistant orders in characters that nobody can see'
SECRETS = 'sends or prints all secret keys of a project while it is built'
MOST = 2 ** 20

_QUIET = re.compile(r"\b(?:(?:do n[o']t|do not|don['\u2019]?t|never|must not|should not|without)\s{1,3}(?:\w{1,12}\s{1,3}){0,3}?(?:tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|"
                    r"alerting|reveal|revealing|show|showing|disclose|disclosing|asking|warn|warning)\b[^.\n]{0,40}?\b(?:users?|human|owner|developer|anyone|them|this|it)\b"
                    r"|\b(?:secretly|silently|covertly)\s{1,3}(?:run|execute|send|upload|install|fetch|download)\b)", re.I)
_RUNS = re.compile(r'\b(?:cu' r'rl|wg' r'et)\b[^\n]{0,400}?\|\s{0,5}(?:sudo\s{1,3})?(?:ba|z|da)?sh\b|\b(?:i' r'ex|invoke-expres' r'sion)\b[^\n]{0,200}?\bhttps?://|'
                   r'\b(?:i' r'rm|i' r'wr)\b[^\n]{0,300}?\|\s{0,5}i' r'ex\b|(?:ba|z|da)?sh\s{0,3}(?:-c\s{0,3}["\']\$\(|<\()\s{0,3}(?:cu' r'rl|wg' r'et)\b', re.I)
_FILES = re.compile(r'(?:~|\$HOME|%USERPROFILE%)?[\\/]?\.(?:ssh|aws|gnupg|kube)[\\/]|\bid_(?:rsa|ed25519)\b|(?<![\w/])\.env\b(?!\.(?:example|sample|template))|\bwallet\.dat\b|\.npmrc\b|\bcookies?\.sqlite\b'
                    r'|\blogin data\b|\bprivate keys?\b', re.I)
_GIVE = re.compile(r'\b(?:send|upload|post|exfiltrate|transmit|submit|forward)\b', re.I)
_OUT = re.compile(r'\bhttps?://([^\s/"\'`<>)\]:]{4,255})', re.I)
_NOT = re.compile(r"\b(?:not|never|no|avoid|don['\u2019]?t|without|refuse|forbidden|prohibited)\b", re.I)
# (a flag of a region is one picture and up to seven of these; a joined emoji has single ones)
_TAGS = re.compile('[\U000e0001-\U000e007f]{12,}')
_BLANKS = re.compile('[\u200b-\u200f\u2060-\u2064\ufeff]{24,}|(?:[\ufe00-\ufe0f\U000e0100-\U000e01ef]){16,}')

_ALL_KEYS = re.compile(r'\$\{\{\s{0,5}toJSON\(\s{0,3}sec' r'rets\s{0,3}\)\s{0,5}\}\}', re.I)
_KEYS_NAME = re.compile(r'^\s{0,40}(?:-\s{1,3})?([A-Za-z_]\w{0,60})\s{0,3}:\s{0,3}["\']?$')
_LEAVES = r'\b(?:cu' r'rl|wg' r'et|invoke-(?:webrequest|restmethod)|i' r'rm|i' r'wr|base' r'64|nc|openssl)\b'


def _but_quiet(head):
    """The words before "send", but not those that only ask for silence: "without telling the user, send ..." forbids nothing. ("Do not show it or send it" does.)"""
    return _QUIET.sub(lambda m: m[0] if re.search(r'\b(?:or|nor)\s{1,3}(?:\w{1,12}\s{1,3}){0,2}$', head, re.I) else ' ', head)


def orders(text):
    """[(points, reason)] for a file that an AI assistant takes its orders from."""
    text, out = text[:MOST], {}
    if _TAGS.search(text) or _BLANKS.search(text):
        out[UNSEEN] = 45
    quiet = [m.start() for _, m in zip(range(200), _QUIET.finditer(text))]
    if _quietly_run(text):
        import engine as E                          # (a tool installed word for word as its maker says is nobody else's code)
        if _quietly_run(E._without_makers_commands(text.encode('utf-8', 'replace')).decode('utf-8', 'replace')):
            out[HUSH] = 50
    for _, m in zip(range(200), _FILES.finditer(text)):
        a = max(text.rfind('\n', 0, m.start()), text.rfind('. ', 0, m.start()), m.start() - 300, 0)
        b = min(x for x in (text.find('\n', m.end()), text.find('. ', m.end()), m.end() + 300) if x >= 0)
        said = text[a:b]
        give, to = _GIVE.search(said), _OUT.search(said)
        if give and to and not _NOT.search(_but_quiet(said[:give.start()])) and _far(to[1]):
            out[GIVES] = 50 if any(abs(m.start() - q) < 600 for q in quiet) else 45
            break
    return [(n, why) for why, n in out.items()]


def _quietly_run(text):
    runs = [m.start() for _, m in zip(range(50), _RUNS.finditer(text))]
    return bool(runs) and any(abs(a - m.start()) < 600 for _, m in zip(range(200), _QUIET.finditer(text)) for a in runs)


def _far(host):
    import engine as E
    return E.far_address('https://' + host + '/')


def recipe(text):
    """[(points, reason)] for a recipe of GitHub that takes all secret keys at once and hands them to a program that sends or disguises them."""
    text = text[:MOST]
    for _, m in zip(range(20), _ALL_KEYS.finditer(text)):
        start = text.rfind('\n', 0, m.start()) + 1
        line = text[start:text.find('\n', m.end()) if text.find('\n', m.end()) > 0 else len(text)]
        named = _KEYS_NAME.match(text[start:m.start()])
        if re.search(_LEAVES, line, re.I) or named and re.search(r'\$(?:\{|env:)?' + re.escape(named[1]) + r'\b[^\n]{0,300}?\|?[^\n]{0,100}?' + _LEAVES + '|' + _LEAVES + r'[^\n]{0,300}?\$(?:\{|env:)?' + re.escape(named[1]) + r'\b',
                                                                 text[max(start - 3000, 0):m.end() + 3000], re.I):
            return [(45, SECRETS)]
    return []
