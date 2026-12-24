# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Test set-up shared by every test file. Import it before any Ellis module.

Ellis works out its data folder from %LOCALAPPDATA% when it is imported, so the tests point that at a temporary folder
first. Nothing here touches the real Ellis data, the real quarantine or anything outside the temporary folder.
Run from the repository root:  python -m unittest discover -s tests -v
"""
import atexit
import os
import shutil
import sys
import tempfile
import time

PREFIX = 'ellis-tests-'


def remove_tree(d, seconds=2.0):
    """Removes a test folder with everything in it, also read-only files and names that end in a dot or a space (which
    Windows only finds with \\\\?\\ in front). An antivirus can hold a file in it for a moment, so it is tried again for a
    while. Never raises: what is still in use stays, and goes with TMP when the run ends."""
    def again(func, p, _):
        try:
            if os.path.islink(p):
                return
            os.chmod(p, 0o700)
            if func in (os.unlink, os.remove, os.rmdir):
                func(p)
        except OSError:
            pass
    d = os.path.abspath(d)
    if os.name == 'nt' and not d.startswith('\\\\'):
        d = '\\\\?\\' + d
    end = time.time() + seconds
    while True:
        try:
            shutil.rmtree(d, onexc=again)
        except OSError:
            pass
        if not os.path.lexists(d) or time.time() >= end:
            return
        time.sleep(0.05)


def remove_file(p, seconds=2.0):
    """Removes one file, if it is there. Like remove_tree, it is tried again for a while when something else (an antivirus
    that looks at the new file) has it open. Raises if that did not help."""
    end = time.time() + seconds
    while os.path.lexists(p):
        try:
            os.chmod(p, 0o600)
            os.remove(p)
        except FileNotFoundError:
            return
        except PermissionError:
            if time.time() >= end:
                raise
            time.sleep(0.05)


def clear_old_runs(temp, days=1):
    """A test run that was stopped never reaches its own clean-up, and one folder can hold 400 MB. This removes the test
    folders that are more than a day old. Each is renamed first: Windows refuses that while a run still uses it."""
    try:
        old = [e for e in os.scandir(temp) if e.name.startswith(PREFIX) and e.is_dir(follow_symlinks=False)
               and not e.is_junction() and time.time() - e.stat(follow_symlinks=False).st_mtime > days * 86400]
    except OSError:
        return
    for e in old:
        gone = os.path.join(temp, f'{PREFIX}old-{os.getpid()}-{e.name[len(PREFIX):][-40:]}')
        try:
            os.rename(e.path, gone)
        except OSError:
            continue
        remove_tree(gone, 0)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if 'ELLIS_TEST_DIR' not in os.environ:
    clear_old_runs(tempfile.gettempdir())
    _tmp = tempfile.mkdtemp(prefix=PREFIX)
    os.environ['ELLIS_TEST_DIR'] = _tmp
    os.environ['LOCALAPPDATA'] = os.path.join(_tmp, 'localappdata')
    os.makedirs(os.environ['LOCALAPPDATA'], exist_ok=True)
    # The engine's data folder on every platform (on Linux and macOS it ignores LOCALAPPDATA), so tests never touch
    # the real ~/.local/share/ellis or ~/Library/Application Support/Ellis. On Windows this is the same folder as before.
    os.environ['ELLIS_DATA_DIR'] = os.path.join(os.environ['LOCALAPPDATA'], 'Ellis')
    atexit.register(remove_tree, _tmp, 0)
TMP = os.environ['ELLIS_TEST_DIR']
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def work_dir(name):
    """A fresh, empty folder for one test."""
    d = tempfile.mkdtemp(prefix=name + '-', dir=TMP)
    return d
