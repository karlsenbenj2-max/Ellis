# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""yararules.py - optional YARA detection layer for Ellis.

Loads a curated, bundled rule set (yara/ellis.yar) once, and scans file data
during a normal scan. Named rule hits are folded into the engine score as HARD
points (outside the signed-valid multiplier), so a valid signature cannot hide a
detection.

Design (keeps CPU light, per the app's "stay out of the way" goal):
  * yara-python is optional. If it is missing, this layer silently disables
    itself and Ellis runs exactly as before (same pattern as the WinVerifyTrust
    fallback in engine.py).
  * Rules are compiled once, lazily, and cached for the process.
  * Only data already being analysed is scanned, and only up to _MAX_SCAN bytes,
    with a match timeout - so a huge or pathological file can't stall a scan.
  * Users can drop extra rules in %LOCALAPPDATA%\\Ellis\\yara\\*.yar.

Public API:
    available()        -> bool
    scan(data, name='')-> list[dict(rule, severity, points, desc, mitre)]
"""
import os
import sys
import threading

try:
    import yara
    # Guard against a same-named module shadowing yara-python (e.g. a bundled
    # rules directory called 'yara' on sys.path): only treat it as available if
    # it is really the yara-python API.
    _AVAILABLE = bool(getattr(yara, 'compile', None))
except Exception:                       # yara-python not installed / failed to load
    yara = None
    _AVAILABLE = False

# severity (from each rule's meta) -> engine points. Added as HARD points.
SEVERITY_POINTS = {'critical': 60, 'high': 38, 'medium': 18, 'low': 8}
_MAX_SCAN = 32 * 1024 * 1024            # never hand more than 32 MiB to YARA
_MATCH_TIMEOUT = 15                     # seconds

_lock = threading.Lock()
_rules = None
_loaded = False


def available():
    return _AVAILABLE


def status():
    """'' when the bundled named rules are loaded and in use, otherwise why not, in plain words. This layer switches
    itself off quietly, so without this a copy of Ellis built without it looks the same as one with it."""
    if not _AVAILABLE:
        return 'yara-python is not part of this copy of Ellis'
    if not os.path.isfile(_bundled_rules()):
        return 'the rules file yara_rules\\ellis.yar is missing'
    return '' if _load() is not None else 'the rules file could not be read'


def _bundled_rules():
    # NOTE: the folder is 'yara_rules', never 'yara' - a 'yara' directory on
    # sys.path (or in the PyInstaller bundle) would shadow the yara-python module.
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, 'yara_rules', 'ellis.yar')


def _user_rules_dir():
    la = os.environ.get('LOCALAPPDATA')
    return os.path.join(la, 'Ellis', 'yara') if la else None


def _load():
    global _rules, _loaded
    if _loaded:
        return _rules
    with _lock:
        if _loaded:
            return _rules
        try:
            _rules = _compile()
        finally:
            _loaded = True          # last: until then other threads wait at the lock instead of finding no rules
        return _rules


def user_rules_stamp():
    """Changes whenever the user's own rule files do."""
    d = _user_rules_dir()
    try:
        return sorted((e.name, e.stat().st_size, e.stat().st_mtime_ns) for e in os.scandir(d)) if d else []
    except OSError:
        return []


def _compile():
    if not _AVAILABLE:
        return None
    srcs = {}
    bundled = _bundled_rules()
    if os.path.isfile(bundled):
        srcs['ellis'] = bundled
    d = _user_rules_dir()
    if d and os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            if fn.lower().endswith(('.yar', '.yara')):
                srcs['user_' + fn] = os.path.join(d, fn)
    if not srcs:
        return None
    try:
        return yara.compile(filepaths=srcs, includes=False)
    except Exception:                   # a broken user rule must not break scanning
        try:
            return yara.compile(filepaths={'ellis': bundled}, includes=False) if os.path.isfile(bundled) else None
        except Exception:
            return None


def scan(data, name='', status=None):
    """Return a list of match dicts for `data` (bytes-like). Never raises. When the rules could not be run to the end
    (a time-out or an error inside YARA), status['error'] is set, so the caller does not take "no match" for "clean"."""
    try:
        rules = _load()
        if rules is None or data is None or not len(data):
            return []
        buf = bytes(data[:_MAX_SCAN])       # cut first: the file may be a map of many gigabytes
    except Exception:
        if status is not None:
            status['error'] = True
        return []
    try:
        matches = rules.match(data=buf, timeout=_MATCH_TIMEOUT)
    except Exception:
        if status is not None:
            status['error'] = True
        return []
    out = []
    for m in matches:
        meta = getattr(m, 'meta', {}) or {}
        sev = str(meta.get('severity', 'medium')).lower()
        out.append({
            'rule': m.rule,
            'severity': sev,
            'points': SEVERITY_POINTS.get(sev, 18),
            'desc': str(meta.get('description', m.rule)),
            'mitre': str(meta.get('mitre', '')),
            'overlaps': str(meta.get('overlaps', '')),
        })
    return out
