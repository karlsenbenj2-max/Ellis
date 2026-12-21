# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Runs the self-test with the engine that was packed into the app. For the release build only.

    ellis-engine.exe native\\engine\\selftest_packed.py <the packed app folder>

selftest.py writes harmless files that look like malware, so antivirus programs react to it. It is therefore not part
of what users install: this script takes it, and only it, from the source tree. Everything it tests is the packed copy."""
import importlib.util
import os
import sys

app_dir = os.path.abspath(sys.argv[1])
root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, app_dir)
spec = importlib.util.spec_from_file_location('selftest', os.path.join(root, 'selftest.py'))
selftest = importlib.util.module_from_spec(spec)
sys.modules['selftest'] = selftest
spec.loader.exec_module(selftest)
import app  # noqa: E402

if os.path.dirname(os.path.abspath(app.__file__)) != app_dir:
    sys.exit('The self-test did not load the packed copy of Ellis.')
sys.exit(app.run_selftest_mode())
