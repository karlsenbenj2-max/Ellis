# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Names that are made to be taken for a program of Windows: a zero for an o, two letters swapped, a letter of another alphabet.

Left out are programs whose neighbours are honest names of their own (notepad2, notepads, service, explore), and a number at the end."""
import unicodedata

NAMES = ('svchost', 'lsass', 'csrss', 'winlogon', 'services', 'smss', 'wininit', 'explorer', 'dllhost', 'rundll32', 'conhost', 'taskhostw', 'taskhost',
         'spoolsv', 'runtimebroker', 'sihost', 'ctfmon', 'searchhost', 'wuauclt', 'regsvr32', 'taskmgr', 'powershell', 'userinit', 'audiodg', 'fontdrvhost',
         'wmiprvse', 'securityhealthservice', 'securityhealthsystray', 'msmpeng', 'searchindexer', 'startmenuexperiencehost', 'applicationframehost', 'werfault')
HONEST = {'service', 'explore', 'explorers', 'explored', 'taskhosts', 'powershelf', 'powershelly'}
_DIGITS = str.maketrans('0135|!$', 'olesils')
_ONE_IS_I = str.maketrans('0135|!$', 'oiesils')
# letters of other alphabets that look like ours
_FOREIGN = str.maketrans('аеорсухіѕԁһјӏԛԝոսοαενικρτυχγɡıⅼℓ', 'aeopcyxisdhjlqwnuoaevikptuxygill')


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
    base = name.replace('\\', '/').rsplit('/', 1)[-1].lower()
    base, dot, ext = base.rpartition('.')
    if ext not in ('exe', 'scr', 'com', 'pif') or not 3 < len(base) < 30:
        return ''
    plain = unicodedata.normalize('NFKC', base).translate(_FOREIGN)
    if base in NAMES or base in HONEST:
        return ''
    for x in NAMES:
        if x in (plain, plain.translate(_DIGITS), plain.translate(_ONE_IS_I)) or _step(plain, x):
            return x + '.exe'
    return ''
