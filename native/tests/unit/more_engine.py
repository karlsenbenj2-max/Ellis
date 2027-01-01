# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The stand-in engine for MoreWindow.cs. It does nothing; the test tells it what to answer ("test_answer", name, value)
asks how often something was called ("test_calls", name), and whether a text was in it as it arrived ("test_raw", name, text)."""
import json
import sys

ANSWERS = {
    'get_state': {'realtime_on': True, 'protection': {'state': 'protected', 'problems': []}, 'quarantine_count': 0,
                  'settings': {'ui_theme': 'modern', 'gatekeeper': 'block'}, 'rules_agreed': True, 'first_run': False,
                  'version': '0.0.0', 'started_hidden': True, 'has_onedrive': False,
                  'allowed': [{'sha256': 'ab' * 32, 'name': 'tool.exe', 'when': '2026-01-01T10:00:00'}]},
    'gate_status': {'ok': True, 'mode': 'block', 'realtime_on': True, 'programs_watch': True, 'held': [], 'locked': [], 'allowed': []},
    'harden_items': [{'key': 'k1', 'label': 'Turn on the first thing', 'default': True},
                     {'key': 'k2', 'label': 'Turn on the second thing', 'default': False}],
    'poll': [], 'quarantine_list': [], 'history_recent': [],
}
calls, raw = {}, {}

for line in sys.stdin:
    m = json.loads(line)
    name, args = m.get('m'), m.get('a') or []
    if name == 'test_answer':
        ANSWERS[args[0]] = args[1]
        r = {'ok': True}
    elif name == 'test_calls':
        r = {'n': len(calls.get(args[0], [])), 'args': calls.get(args[0], [])}
    elif name == 'test_raw':
        r = {'has': args[1].lower() in ascii(raw.get(args[0], '')).lower()}
    else:
        raw[name] = args
        calls.setdefault(name, []).append(args)
        r = ANSWERS.get(name, {'ok': True})
    sys.stdout.write(json.dumps({'id': m.get('id'), 'r': r}) + '\n')
    sys.stdout.flush()
