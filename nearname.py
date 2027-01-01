# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Names that are made to be taken for a program of Windows: a zero for an o, two letters swapped, a letter of another alphabet.

Left out are programs whose neighbours are honest names of their own (notepad2, notepads, service, explore), and a number at the end."""
import re
import unicodedata

NAMES = ('svchost', 'lsass', 'csrss', 'winlogon', 'services', 'smss', 'wininit', 'explorer', 'dllhost', 'rundll32', 'conhost', 'taskhostw', 'taskhost',
         'spoolsv', 'runtimebroker', 'sihost', 'ctfmon', 'searchhost', 'wuauclt', 'regsvr32', 'taskmgr', 'powershell', 'userinit', 'audiodg', 'fontdrvhost',
         'wmiprvse', 'securityhealthservice', 'securityhealthsystray', 'msmpeng', 'searchindexer', 'startmenuexperiencehost', 'applicationframehost', 'werfault')
HONEST = {'service', 'explore', 'explorers', 'explored', 'taskhosts', 'powershelf', 'powershelly',
          'ssms', 'winunit', 'wininst', 'wininet', 'exploder', 'audiodb', 'audiodj', 'audiod', 'winlogo', 'tskmgr', 'xplorer'}
# (Service1 is what Visual Studio calls every new service)
_NUMBERED = re.compile(r'service.|explore\d|taskhost\d')
# signs that are not seen, or seen as a blank
UNSEEN = re.compile('[\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202c\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0]')
_DIGITS = str.maketrans('0135|!$', 'olesils')
_ONE_IS_I = str.maketrans('0135|!$', 'oiesils')
# letters of other alphabets that look like ours
_FOREIGN = str.maketrans('аеорсухіѕԁһјӏԛԝոսοαενικρτυχγɡıⅼℓ', 'aeopcyxisdhjlqwnuoaevikptuxygill')


def plain(text):
    """The text as it looks: signs that are not seen are blanks, and letters of other alphabets the ones of ours they look like."""
    return unicodedata.normalize('NFKC', UNSEEN.sub(' ', text)).translate(_FOREIGN)


def _shape(s):
    """The same for names that look the same: Isass with a capital i, dllh0st, ctfrnon."""
    return s.translate(_DIGITS).replace('i', 'l').replace('rn', 'm').replace('vv', 'w').strip(' ._-')


_SHAPES = {_shape(x): x for x in NAMES}


def _step(a, b):
    """Is a made from b with one letter more, less, other, or with two swapped? For short names only what cannot be another word."""
    if abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b) and a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]:
        return True
    if len(a) > len(b):                                             # one more: of a short name only a letter that is doubled
        return a[i + 1:] == b[i:] and not (i == len(b) and a[i].isdigit()) and (len(b) >= 7 or i > 0 and a[i] == a[i - 1])
    if len(a) < len(b):
        return a[i:] == b[i + 1:] and (len(b) >= 7 or i > 0 and b[i] == b[i - 1])
    return len(b) >= 7 and a[i + 1:] == b[i + 1:]


def taken_for(name):
    """The program of Windows that this name of a program is made to be taken for, or ''. It is '' for the right name itself."""
    base = name.replace('\\', '/').rsplit('/', 1)[-1].lower().rstrip('. ')
    base, dot, ext = base.rpartition('.')
    if ext not in ('exe', 'scr', 'com', 'pif') or not 3 < len(base) < 30:
        return ''
    if base in NAMES or base in HONEST or _NUMBERED.fullmatch(base):
        return ''
    seen = plain(base).strip()
    if _shape(seen) in _SHAPES:
        return _SHAPES[_shape(seen)] + '.exe'
    for x in NAMES:
        # (one letter put in front makes another name: iExplorer, eServices)
        if x in (seen, seen.translate(_DIGITS), seen.translate(_ONE_IS_I)) or _step(seen, x) and not (seen[1:] == x and seen[0] != x[0]):
            return x + '.exe'
    return ''
