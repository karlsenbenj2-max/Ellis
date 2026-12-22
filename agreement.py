# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The rules everyone agrees to before using Ellis: shown by the app on first run, by Setup and by ellis-scan.
TERMS.md has the same list under "THE RULES IN SHORT"; tests/test_agreement.py keeps every copy in step.

Wording note: these are written to hold up under the Australian Consumer Law. They limit liability "to the extent the
law allows" and keep non-excludable rights, instead of claiming absolute immunity or making the user pay for any
damage, which could be misleading or an unfair term and so unenforceable."""
import hashlib
import os
import time

TERMS_VERSION = '4'

TITLE = 'Do you agree to these rules?'

RULES = [
    'Ellis is free and comes with no warranty. It is given "as is".',
    'You use Ellis at your own risk. To the extent the law allows, the authors are not responsible for any damage '
    'to your device, loss of data or other loss that comes from using it.',
    'You are responsible for the choices you make in Ellis, such as what you quarantine, delete, stop or change, '
    'and for keeping backups of anything that matters to you.',
    'You use Ellis only on computers you own or are allowed to manage.',
    'Ratings are automated opinions and can be wrong. Ellis does not replace your antivirus: keep it switched on.',
    'If you turn on online checks, you follow the terms of those services.',
    'You use Ellis lawfully: not to harm other people or their computers, and not where export or sanctions laws '
    'forbid it.',
    'Nothing in these rules takes away rights you have under consumer law that cannot be excluded, or under the GPL '
    'licence.',
    'The full Terms of Use (TERMS) apply. By agreeing, you confirm you have read them.',
]


def text():
    """The rules as numbered plain text."""
    return '\n'.join(f'{i}. {r}' for i, r in enumerate(RULES, 1))


def digest():
    return hashlib.sha256(text().encode('utf-8')).hexdigest()


def record_path(data_dir):
    return os.path.join(data_dir, 'agreement.txt')


def stamp(product):
    """One line that records what was agreed to, and when."""
    return f'{time.strftime("%Y-%m-%d %H:%M:%S %z")}|{product}|terms version {TERMS_VERSION}|rules sha256 {digest()}'


def accepted(data_dir):
    """True when the current terms version was agreed to on this computer."""
    try:
        with open(record_path(data_dir), encoding='utf-8', errors='replace') as f:     # one odd byte must not stop Ellis
            return any(f'|terms version {TERMS_VERSION}|' in line for line in f)
    except OSError:
        return False


def record(data_dir, product):
    """Adds a line; earlier lines are kept so there is a history of what was agreed."""
    os.makedirs(data_dir, exist_ok=True)
    line = stamp(product)
    with open(record_path(data_dir), 'a', encoding='utf-8') as f:
        f.write(line + '\n')
    return line
