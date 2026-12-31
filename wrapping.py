# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""How a zip file is put together: some are only there to get a program past the eyes of the user or of an antivirus.

What the files in it do is rated elsewhere. Here it is about what lies next to what: nothing but a script with the name of a document, a shortcut
next to programs that Windows does not show, archives in archives in archives, a note that says how to turn the protection off."""
import re

import engine as E

LONE = 'holds nothing but a script that has the name of a document'
BESIDE = 'holds a shortcut next to programs that Windows does not show'
CHAIN = 'is packed into itself several times, which hides what is in it'
NOTE = 'holds a note that tells you to turn off your protection before you start the program in it'
KEY = 'holds a locked archive with a program and the password for it, so that no antivirus can look inside'
SCRIPTS = frozenset('js jse vbs vbe wsf wsh hta lnk scr pif com'.split())
PROGRAMS = SCRIPTS | frozenset('exe dll bat cmd ps1 msi cpl'.split())
PACKED = frozenset('zip rar 7z iso img tar gz tgz cab'.split())
_PAPER = re.compile(r'(?<![a-z])(?:invoice|payment|receipt|statement|scan(?:ned)?|documents?|contract|agreement|purchase[ _.-]?order|remittance|shipping|shipment|delivery|parcel|tracking|'
                    r'refund|tax(?:es)?|payslip|salary|resume|voicemail|fax|rechnung|mahnung|lieferung|facture|devis|factura|recibo|fattura|bolletta|faktura|nota[ _.-]?fiscal|boleto)(?![a-z])', re.I)
_OFF = re.compile(r'\b(?:turn(?:ing)?[ -]{0,2}off|switch[ -]{0,2}off|disabl(?:e|ing)|deactivat(?:e|ing)|shut[ -]{0,2}down|pause)\b[^.\n]{0,60}?'
                  r'\b(?:anti[ -]?virus|windows (?:defender|security)|defender|real[ -]?time protection|smart ?screen|av)\b', re.I)
_PASSWORD = re.compile(r'(?<![a-z])(?:pass(?:word|wort|code)?|pw|contrase\u00f1a|mot de passe|\u043f\u0430\u0440\u043e\u043b\u044c)(?![a-z])', re.I)
_CHAIN = 4


def _base(name):
    return name.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]


def signs(archive, files, read, members, locked):
    """[(points, reason)] for one zip file. files: [(name, hidden)]; read(name) returns the start of a file as text or ''; members: the results of what
    was looked at; locked: how many of its own files are locked."""
    out = []
    kinds = [E.ext_of(n) for n, _ in files]
    if len(files) == 1 and not locked:
        if kinds[0] in SCRIPTS and (_PAPER.search(_base(files[0][0])) or _PAPER.search(_base(archive))):
            out.append((25, LONE))
    shown = [k for (n, h), k in zip(files, kinds) if not h]
    if 'lnk' in shown and any(h and k in PROGRAMS for (n, h), k in zip(files, kinds)):
        out.append((45, BESIDE))
    if len(files) <= 30 and (locked or any(k in PROGRAMS or k in PACKED for k in kinds)):
        notes = [read(n) for (n, _), k in list(zip(files, kinds)) if k in ('txt', 'nfo', 'rtf')][:5]
        if any(_OFF.search(x) for x in notes):
            out.append((20, NOTE))
        inside = [m for m in members if any(t.startswith('password-protected archive hiding') for _, t, _ in m['reasons'])]
        if inside and len(files) <= 6 and (any(_PASSWORD.search(x) for x in notes) or any(_PASSWORD.search(_base(n)) for n, _ in files) or _PASSWORD.search(_base(archive))):
            out.append((20, KEY))
    return out


def depth(files, members):
    """How many archives lie in one another down to a single program: 1 for a zip file with nothing but a program, 0 for any other."""
    if len(files) != 1:
        return 0
    kind = E.ext_of(files[0][0])
    if kind in PROGRAMS:
        return 1
    below = members[0].get('chain', 0) if kind in PACKED and len(members) == 1 else 0
    return below + 1 if below else 0


def chain(n):
    return [(25, CHAIN)] if n == _CHAIN else []         # (said once: the archives around it count what is in them)
