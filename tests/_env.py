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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if 'ELLIS_TEST_DIR' not in os.environ:
    _tmp = tempfile.mkdtemp(prefix='ellis-tests-')
    os.environ['ELLIS_TEST_DIR'] = _tmp
    os.environ['LOCALAPPDATA'] = os.path.join(_tmp, 'localappdata')
    os.makedirs(os.environ['LOCALAPPDATA'], exist_ok=True)
    # The engine's data folder on every platform (on Linux and macOS it ignores LOCALAPPDATA), so tests never touch
    # the real ~/.local/share/ellis or ~/Library/Application Support/Ellis. On Windows this is the same folder as before.
    os.environ['ELLIS_DATA_DIR'] = os.path.join(os.environ['LOCALAPPDATA'], 'Ellis')
    atexit.register(shutil.rmtree, _tmp, True)
TMP = os.environ['ELLIS_TEST_DIR']
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def work_dir(name):
    """A fresh, empty folder for one test."""
    d = tempfile.mkdtemp(prefix=name + '-', dir=TMP)
    return d
