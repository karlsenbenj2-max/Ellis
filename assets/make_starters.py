# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Makes pystarters.py: the fingerprints of the starters that PyInstaller puts in front of the programs it packs.

    python assets/make_starters.py

Fetches every published PyInstaller package for Windows from PyPI (about 200 MB), checks it against the SHA-256 that PyPI
gives for it, and fingerprints the starters in it. The packages stay in memory; nothing in them is unpacked to disk or run.
Ellis itself never does this: it only comes with the finished list."""
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import pypack  # noqa: E402

FIRST = (3, 6)                  # the oldest version to look at
STARTER = re.compile(r'bootloader/Windows-(32bit|64bit)(?:-(intel|arm))?/(runw?)\.exe\Z')
HEAD = '''# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The starters that come with PyInstaller for Windows, by fingerprint (pypack.starter_id). In a program with one of these,
all that is the program's own lies in the package behind it. Made by assets/make_starters.py from the packages on PyPI; a
version that is missing here only means that its starter is rated like any other program."""
STARTERS = {
'''


def number(v):
    return tuple(int(x) for x in v.split('.'))


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'python-urllib'}), timeout=60) as f:
        return f.read()


def starters(job):
    """[(version, what for, console or windows, fingerprint)] of one package."""
    version, f = job
    raw = get(f['url'])
    if hashlib.sha256(raw).hexdigest() != f['digests']['sha256']:
        raise SystemExit(f"{f['filename']} is not the file that PyPI lists")
    if f['filename'].endswith('.whl'):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            files = [(n, z.read(n)) for n in z.namelist() if STARTER.search(n)]
    else:
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            files = [(m.name, t.extractfile(m).read()) for m in t if m.isfile() and STARTER.search(m.name)]
    out = []
    for n, x in files:
        bits, cpu, which = STARTER.search(n).groups()
        out.append((version, bits.replace('bit', '-bit') + (' ARM' if cpu == 'arm' else ''),
                    'with windows' if which == 'runw' else 'with a console', pypack.starter_id(x)))
    return out


def main():
    jobs = []
    for version, files in json.loads(get('https://pypi.org/pypi/pyinstaller/json'))['releases'].items():
        if not re.fullmatch(r'[\d.]+', version) or number(version) < FIRST:
            continue
        wheels = [f for f in files if re.search(r'-win\w+\.whl\Z', f['filename'])]
        jobs += [(version, f) for f in wheels or files if f['filename'].endswith(('.whl', '.tar.gz'))]
    found = {}
    with ThreadPoolExecutor(6) as pool:
        for rows in pool.map(starters, jobs):
            for version, cpu, kind, mark in rows:
                if len(mark) != 64:
                    raise SystemExit(f'no fingerprint for a starter of {version}')
                found.setdefault(mark, (set(), cpu, kind))[0].add(version)
    lines = []
    for mark, (versions, cpu, kind) in found.items():
        vs = sorted(versions, key=number)
        lines.append((number(vs[0]), cpu, kind, f"    '{mark}': '{vs[0]}{' to ' + vs[-1] if len(vs) > 1 else ''}, {cpu}, {kind}',\n"))
    with open(os.path.join(ROOT, 'pystarters.py'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(HEAD + ''.join(x[3] for x in sorted(lines)) + '}\n')
    print(f'{len(jobs)} packages, {len(found)} different starters')


if __name__ == '__main__':
    main()
