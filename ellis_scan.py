# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""ellis-scan: Ellis's file checks as a command, for Linux, macOS and Windows.

It rates files for Windows threats (programs, scripts, shortcuts, documents and archives), for example downloads
or a USB stick before they reach a Windows PC. It works offline: nothing leaves the computer (only --check-update asks
GitHub for the newest version), and it never changes, moves or deletes a file.

Exit codes: 0 nothing rated Medium or above, 1 something was, 2 error or usage problem, 3 the main points of the terms
were not confirmed, 4 nothing rated Medium or above, but something could not be fully checked.
"""
import argparse
import json
import os
import re
import sys

import agreement

VERSION = '1.8.10'
PRODUCT = 'ellis-scan'
LEVEL_NAMES = {'clean': 'Allowed', 'low': 'Low', 'medium': 'Medium', 'high': 'High', 'critical': 'Critical'}


def out(s=''):
    print(s, flush=True)


def err(s=''):
    print(s, file=sys.stderr, flush=True)


def shown(s):
    """Text with a file name in it, safe to print: a name may hold line breaks and codes that make a terminal hide or
    change what is shown. Those are written out (\\n, \\x1b); every other character, whatever the language, stays."""
    return re.sub('[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]',
                  lambda m: m.group().encode('unicode_escape').decode('ascii'), str(s))


def ask_agreement(data_dir, assume_yes, interactive):
    """True when the main points of the terms are confirmed (now or earlier)."""
    if agreement.accepted(data_dir):
        return True
    if assume_yes:
        agreement.record(data_dir, f'{PRODUCT} {VERSION} --accept-terms')
        return True
    err('=' * 72)
    err(f'  {agreement.TITLE.upper()}')
    err('=' * 72)
    err()
    for i, r in enumerate(agreement.RULES, 1):
        err(f'  {i}. {r}')
        err()
    err('  Full terms: TERMS.txt next to this program, or TERMS.md at')
    err('  https://github.com/karlsenbenj2-max/Ellis')
    err()
    if not interactive:
        err('To confirm this without a prompt, run again with --accept-terms.')
        return False
    err('  ' + agreement.CONFIRM.replace(', including what point 3 says it does by itself', ''))      # point 3 is about Windows
    sys.stderr.write('Type "yes" to confirm, anything else to stop: ')     # stderr: never mixed into --json output
    sys.stderr.flush()
    try:
        a = input()
    except (EOFError, KeyboardInterrupt):
        a = ''
        err()
    if a.strip().lower() not in ('yes', 'y'):
        err('Not confirmed. Nothing was checked.')
        return False
    agreement.record(data_dir, f'{PRODUCT} {VERSION}')
    err()
    return True


def main(argv=None):
    for s in (sys.stdout, sys.stderr):              # into a pipe or file, a name outside the PC's code page must not end the scan
        try:
            s.reconfigure(errors='backslashreplace')
        except (AttributeError, ValueError):
            pass
    try:
        return _main(argv)
    except KeyboardInterrupt:
        err()
        err('Stopped.')
        return 2
    except Exception as e:                          # e.g. the data folder can't be created: an error, never "found"
        err(f'{PRODUCT}: error: {e.__class__.__name__}: {shown(e)}')
        return 2


def _main(argv=None):
    p = argparse.ArgumentParser(
        prog=PRODUCT,
        description='Check files for Windows threats. Offline, apart from --check-update; never changes, moves or deletes a file. '
                    'Not affiliated with or endorsed by Microsoft.',
        epilog='Exit codes: 0 nothing Medium or above, 1 something was, 2 error, 3 terms not confirmed, '
               '4 nothing Medium or above, but something could not be fully checked.')
    p.add_argument('paths', nargs='*', help='files or folders to check')
    p.add_argument('--json', action='store_true', help='one JSON object per file, on standard output')
    p.add_argument('--all', action='store_true', help='list Low files too')
    p.add_argument('--accept-terms', action='store_true',
                   help='confirm the main points of the terms (shown with --rules) without a prompt, for scripts')
    p.add_argument('--rules', action='store_true', help='show the main points of the terms and exit')
    p.add_argument('--version', action='version', version=f'{PRODUCT} {VERSION}')
    p.add_argument('--check-update', action='store_true',
                   help='ask GitHub whether a newer Ellis is out, then exit (nothing is downloaded or changed)')
    a = p.parse_args(argv)

    if a.check_update:
        import updater
        r = updater.check(VERSION)
        if not r.get('ok'):
            err(f'{PRODUCT}: could not check for updates: {r.get("error")}')
            return 2
        if r.get('newer'):
            out(f'{PRODUCT} {r["latest"]} is available (you have {VERSION}): {r["page"]}')
        else:
            out(f'{PRODUCT} {VERSION} is up to date.')
        return 0

    if a.rules:
        out(agreement.TITLE)
        out()
        out(agreement.text())
        return 0
    if not a.paths:
        p.print_usage(sys.stderr)
        err(f'{PRODUCT}: give at least one file or folder')
        return 2

    import engine as E                              # after argument errors, so --help stays quick
    if not ask_agreement(E.APP_DIR, a.accept_terms, sys.stdin.isatty()):
        return 3
    note = E.iocs_note()
    if note:
        err(f'{PRODUCT}: {note}')

    missing = [x for x in a.paths if not os.path.exists(x)]
    for x in missing:
        err(f'{PRODUCT}: not found: {shown(x)}')
    roots = [os.path.abspath(x) for x in a.paths if os.path.exists(x)]
    if not roots:
        return 2

    import yararules
    why = yararules.status()
    if why:                                         # said, not hidden: the release build also looks for this line
        err(f'{PRODUCT}: named rules (YARA) are not in use: {why}')

    unread = []
    files = (f for r in roots for f in E.iter_files(r, unread=unread, picked=True))
    settings = {'defender': False, 'online': False}
    flagged = errors = count = partly = 0
    show_progress = sys.stderr.isatty() and not a.json
    try:
        for r in E.scan_files(files, settings, batch=1):        # every result is shown before the next file is read
            count += 1
            lvl = r.get('level') or 'low'
            risky = lvl in E.LEVELS and E.LEVELS.index(lvl) >= 1      # 'clean' (a file you allowed) is not a level
            flagged += risky
            if r.get('error'):
                errors += 1
            gap = not r.get('error') and not r.get('allowed') and bool(r.get('incomplete') or r.get('kind') == 'cloud')
            partly += gap
            if a.json:
                out(json.dumps({'path': r.get('path'), 'level': lvl, 'score': r.get('score'),
                                'reasons': [t for pts, t, h in r.get('reasons') or [] if pts > 0],
                                'sha256': r.get('sha256') or '', 'error': r.get('error') or '',
                                'verdict': r.get('verdict') or '', 'incomplete': gap or bool(r.get('error'))}))
                continue
            if show_progress:
                sys.stderr.write(f'\r  checked {count} file(s)...')
                sys.stderr.flush()
            if risky or a.all or gap or r.get('error'):
                if show_progress:
                    sys.stderr.write('\r\x1b[K')
                out(f'{LEVEL_NAMES[lvl]:<8} {r.get("score", 0):>3}  {shown(r.get("path"))}')
                for pts, t, h in sorted(r.get('reasons') or [], key=lambda x: -x[0])[:6]:
                    if pts > 0:
                        out(f'               - {shown(t)}')
                if r.get('error'):
                    out(f'               ! {shown(r["error"])}')
                elif gap:
                    out('               ! not everything in this file could be checked')
    except KeyboardInterrupt:
        err('\nStopped.')
        return 2
    for d in unread:
        err(f'{PRODUCT}: could not check everything in this folder: {shown(d)}')
    if not a.json:
        if show_progress:
            sys.stderr.write('\r\x1b[K')
        out()
        out(f'Checked {count} file(s): {flagged} rated Medium or above.' + (f' {errors} could not be read.' if errors else '')
            + (f' {partly} could not be fully checked.' if partly else ''))
        out('Ratings are automated opinions and can be wrong. Keep your antivirus switched on.')
    return 1 if flagged else 2 if missing or errors else 4 if partly or unread else 0


if __name__ == '__main__':
    sys.exit(main())
