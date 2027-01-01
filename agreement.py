# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The main points everyone confirms before using Ellis: shown by the app on first run, by Setup and by ellis-scan.
TERMS.md has the same list under "THE MAIN POINTS"; tests/test_agreement.py keeps every copy in step.

Wording note, for whoever changes these (reviewed 23 December 2026):
- The user's legal rights come first and everything else is subject to them. Courts in Australia have found terms
  misleading that denied rights people have and only took it back in small print further down.
- They say what Ellis does by itself and what can go wrong before the user chooses. A plain warning, given in time, is
  worth more than a long list of exclusions, and Ellis may only act on a computer with the consent of whoever manages it.
- They claim no absolute immunity and never make the user pay for anything.
- They are not a condition of the GPL, which needs no acceptance to run a program.
A change here needs a new TERMS_VERSION, and then everyone is asked again."""
import hashlib
import os
import sys
import time

TERMS_VERSION = '6'

TITLE = 'Read this before you use Ellis'
CONFIRM = ('I have read this. The computer is mine or I am allowed to manage it, and I want to use Ellis, including what '
           'point 3 says it does by itself.')

RULES = [
    'Your legal rights come first. Nothing here takes away a right that the law does not let anyone take away, such as '
    'your rights under the Australian Consumer Law, or your rights under the GPL licence. Every point below is subject '
    'to this one.',
    'Ellis does not catch everything, and it can be wrong. Its ratings are automated opinions. It does not replace your '
    'antivirus: keep that switched on, and keep backups of anything that matters to you.',
    'On Windows, Ellis does two things without asking you each time. It moves a file into quarantine when it is rated '
    'Critical and reported as malware; you can restore it. And its Gatekeeper pauses programs that start from outside '
    'Windows and Program Files for up to 3 seconds while it checks them. One that looks risky stays paused until you '
    'choose Allow or Block. Block closes it, so unsaved work in it is lost. Gatekeeper cannot pause every program or '
    'check each one in time. You can switch both off.',
    'Everything else is your choice. Quarantining, deleting, stopping or blocking the wrong thing, or changing Windows '
    'settings, can stop a program or part of Windows from working. Most of it can be undone. Deleting cannot.',
    'Ellis is free, made by a volunteer, and given as it is, with no promise that it works or suits you. Subject to '
    'point 1, the authors do not accept responsibility for loss or damage from using it, such as lost files, missed '
    'malware or a computer that stops working, even if a mistake in Ellis caused it. If you do not want to take that '
    'risk, do not use Ellis.',
    'Use Ellis only on a computer you own or are allowed to manage. It keeps a record on that computer of programs that '
    'start, commands that look suspicious and the extensions in your browsers. If other people use the computer, tell '
    'them. Never use it to watch anyone.',
    'Online checks are off until you turn them on. The services behind them have their own terms, and some are not for '
    'use at work.',
    'Use Ellis lawfully, and never to harm other people or their computers.',
    'The full Terms of Use say all of this in more detail.',
]


def text():
    """The main points as numbered plain text."""
    return '\n'.join(f'{i}. {r}' for i, r in enumerate(RULES, 1))


def digest():
    return hashlib.sha256(text().encode('utf-8')).hexdigest()


def terms_digest():
    """SHA-256 of the full terms that came with this copy, or '' when they are not there. It goes into the record, so it
    also says which full text belonged to the points that were confirmed."""
    here = os.path.dirname(os.path.abspath(__file__))
    for folder in (here, os.path.dirname(os.path.abspath(sys.executable))):     # next to the code, or next to ellis-scan
        for name in ('TERMS.txt', 'TERMS.md'):
            try:
                with open(os.path.join(folder, name), encoding='utf-8') as f:   # line ends as \n, like Setup's copy
                    return hashlib.sha256(f.read().encode('utf-8')).hexdigest()
            except (OSError, UnicodeDecodeError):
                pass
    return ''


def record_path(data_dir):
    return os.path.join(data_dir, 'agreement.txt')


def stamp(product):
    """One line that records what was confirmed, and when."""
    full = terms_digest()
    return (f'{time.strftime("%Y-%m-%d %H:%M:%S %z")}|{product}|terms version {TERMS_VERSION}|rules sha256 {digest()}'
            + (f'|terms sha256 {full}' if full else ''))


def accepted(data_dir, wait=2.0):
    """True when the current terms version was confirmed on this computer. A backup or another antivirus may have the
    record open for a moment, so a reading that fails is repeated for `wait` seconds. One that cannot be read counts as
    not confirmed."""
    end = time.monotonic() + wait
    while True:
        try:
            with open(record_path(data_dir), encoding='utf-8', errors='replace') as f:     # one odd byte must not stop Ellis
                return any(f'|terms version {TERMS_VERSION}|' in line for line in f)
        except FileNotFoundError:
            return False
        except OSError:
            if time.monotonic() >= end:
                return False
            time.sleep(0.1)


def record(data_dir, product):
    """Adds a line; earlier lines are kept so there is a history of what was confirmed."""
    os.makedirs(data_dir, exist_ok=True)
    line = stamp(product)
    with open(record_path(data_dir), 'a', encoding='utf-8') as f:
        f.write(line + '\n')
    return line
