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
  * Rules are compiled once, lazily, and cached for the process; again when a scan
    starts and the user's own rule files have changed (refresh()).
  * Only data already being analysed is scanned, and only up to _MAX_SCAN bytes,
    with a match timeout - so a huge or pathological file can't stall a scan.
  * Users can drop extra rules in %LOCALAPPDATA%\\Ellis\\yara\\*.yar.

Public API:
    available()        -> bool
    scan(data, name='')-> list[dict(rule, severity, points, desc, mitre)]
"""
import importlib.util
import io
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


def _refused():
    """yara-python is there, but Windows did not load it: it is not signed, so Smart App Control or another program that
    decides what may run can block it."""
    if _AVAILABLE:
        return False
    try:
        spec = importlib.util.find_spec('yara')
        return bool(spec and spec.origin and spec.origin.lower().endswith('.pyd'))
    except (ImportError, ValueError, AttributeError):
        return False

# severity (from each rule's meta) -> engine points. Added as HARD points.
SEVERITY_POINTS = {'critical': 60, 'high': 38, 'medium': 18, 'low': 8}
_MAX_SCAN = 32 * 1024 * 1024            # never hand more than 32 MiB to YARA
_MATCH_TIMEOUT = 15                     # seconds

_lock = threading.Lock()
_rules = None
_loaded = False
_stamp = None                           # user_rules_stamp() from just before _rules was compiled
_own_rules = True               # False: the bundled rules file is there but could not be loaded
_skipped = []                   # the user's own rule files that do not work, so they are not in use


_finders = {}                   # (frozenset of words, also as UTF-16?) -> (the words in order, one compiled rule for each)


def available():
    return _AVAILABLE


def _small(rules):
    """The same compiled rules in as much memory as they need. YARA sets aside more than 10 MB for each set it compiles, even for a
    few words, and keeps that for as long as the set lives. Rules it has loaded take their real size, often under 1 MB."""
    try:
        kept = io.BytesIO()
        rules.save(file=kept)
        kept.seek(0)
        return yara.load(file=kept)
    except Exception:
        return rules


def words_in(data, words, wide=True):
    """Which of `words` (a frozenset of ASCII bytes) occur in `data`, as they are or (wide) as UTF-16. All are looked for in
    one pass over the data. None when YARA is not there or gave no answer: then the caller has to look itself."""
    if not _AVAILABLE:
        return None
    try:
        known = _finders.get((words, wide))
        if known is None:
            order = sorted(words)
            text = '\n'.join('rule w%d { strings: $a = "%s" ascii%s condition: $a }'
                             % (i, ''.join('\\x%02x' % c for c in w), ' wide' if wide else '')
                             for i, w in enumerate(order))
            known = order, _small(yara.compile(source=text, includes=False))
            if len(_finders) >= 16:             # the word lists change with an update of the threat data only
                _finders.clear()
            _finders[words, wide] = known
        order, rules = known
        return {order[int(m.rule[1:])] for m in rules.match(data=data, fast=True, timeout=_MATCH_TIMEOUT)}
    except Exception:
        return None


def status():
    """'' when the bundled named rules are loaded and in use, otherwise why not, in plain words. This layer switches
    itself off quietly, so without this a copy of Ellis built without it looks the same as one with it."""
    if _refused():
        return 'Windows did not load yara-python, which is there but not signed'
    if not _AVAILABLE:
        return 'yara-python is not part of this copy of Ellis'
    if not os.path.isfile(_bundled_rules()):
        return 'the rules file yara_rules\\ellis.yar is missing'
    return '' if _load() is not None and _own_rules else 'the rules file could not be read'


def skipped():
    """Names of the user's own rule files that are not in use because they contain an error."""
    return list(_skipped)


def _bundled_rules():
    # NOTE: the folder is 'yara_rules', never 'yara' - a 'yara' directory on
    # sys.path (or in the PyInstaller bundle) would shadow the yara-python module.
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, 'yara_rules', 'ellis.yar')


def _user_rules_dir():
    la = os.environ.get('LOCALAPPDATA')
    return os.path.join(la, 'Ellis', 'yara') if la else None


def _load():
    global _rules, _loaded, _stamp
    if _loaded:
        return _rules
    with _lock:
        if _loaded:
            return _rules
        _stamp = user_rules_stamp()
        try:
            _rules = _compile()
        finally:
            _loaded = True          # last: until then other threads wait at the lock instead of finding no rules
        return _rules


def refresh():
    """Called when a scan starts: loads the rules again if the user's own rule files have changed since. Returns the
    stamp of the rules in use, which remembered clean results depend on."""
    global _rules, _stamp
    now = user_rules_stamp()
    if _loaded and now != _stamp:
        with _lock:
            now = user_rules_stamp()
            if now != _stamp:
                _rules, _stamp = _compile(), now
    return now


def user_rules_stamp():
    """Changes whenever the user's own rule files do."""
    d = _user_rules_dir()
    try:
        return sorted((e.name, e.stat().st_size, e.stat().st_mtime_ns) for e in os.scandir(d)) if d else []
    except OSError:
        return []


def _source(path):
    """The text of a rules file. YARA cannot open a path with letters outside the PC's own code page (a Windows user
    name such as José or one in Cyrillic is enough), so the file is read here. In a file that is not UTF-8, bytes
    above 127 become \\xNN, which means the same bytes to YARA."""
    with open(path, 'rb') as f:
        raw = f.read()
    try:
        return raw.decode('utf-8-sig')
    except UnicodeDecodeError:
        return raw.decode('ascii', 'backslashreplace')


def _compile():
    global _own_rules
    _own_rules, _skipped[:] = True, []
    if not _AVAILABLE:
        return None
    srcs = {}
    bundled = _bundled_rules()
    if os.path.isfile(bundled):
        try:
            srcs['ellis'] = _source(bundled)
            yara.compile(sources=srcs, includes=False)
        except Exception:
            srcs.clear()
            _own_rules = False          # scan() then says so, instead of taking "no match" for "clean"
    own = dict(srcs)
    d = _user_rules_dir()
    if d and os.path.isdir(d):
        try:
            names = sorted(os.listdir(d))
        except OSError as e:            # a folder Ellis may not read must not switch the bundled rules off
            names = []
            _tell('the folder with your own named rules could not be read, so those rules are not used', e)
        for fn in names:
            if fn.lower().endswith(('.yar', '.yara')):
                try:                    # each file alone first: a broken user rule must not take the others with it
                    text = _source(os.path.join(d, fn))
                    yara.compile(sources={'user_' + fn: text}, includes=False)
                    srcs['user_' + fn] = text
                except Exception as e:
                    _skipped.append(fn)
                    _tell(f'your own rules file {fn} has an error and is not used', e)
    if not srcs:
        return None
    try:
        return _small(yara.compile(sources=srcs, includes=False))
    except Exception as e:              # too many rules together, for example: at least the bundled ones
        if len(srcs) > len(own):
            _tell('your own rules files could not be loaded together and are not used', e)
        _skipped.extend(k[5:] for k in srcs if k != 'ellis')
        try:
            return _small(yara.compile(sources=own, includes=False)) if own else None
        except Exception:
            _own_rules = False
            return None


def _tell(what, e):
    """One line in Ellis's log, when this is the app (protect.py keeps the log)."""
    try:
        log = getattr(sys.modules.get('protect'), 'log_event', None)
        if log:
            log('warning', f'{what}: {str(e)[:200]}')
    except Exception:
        pass


def scan(data, name='', status=None):
    """Return a list of match dicts for `data` (bytes-like). Never raises. When the rules could not be run to the end
    (a time-out or an error inside YARA) or the bundled rules could not be loaded (status['why']), status['error'] is
    set, so the caller does not take "no match" for "clean"."""
    try:
        rules = _load()
        if not _own_rules and status is not None:
            status['error'], status['why'] = True, 'could not be loaded, so they were not used'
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
