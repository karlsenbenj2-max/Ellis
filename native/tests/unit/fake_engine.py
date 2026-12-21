# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A stand-in for the Ellis engine, for the native window's tests: it answers calls with fixed data and does nothing."""
import json
import sys
import threading

lock = threading.Lock()


def send(o):
    with lock:
        sys.stdout.write(json.dumps(o) + '\n')
        sys.stdout.flush()


STATE = {'realtime_on': True, 'protection': {'state': 'protected', 'problems': []}, 'settings': {}, 'quarantine_count': 0,
         'rules_agreed': True, 'first_run': False, 'version': '0.0.0', 'started_hidden': True}

for line in sys.stdin:
    m = json.loads(line)
    if 'answer' in m:
        continue
    name, args = m.get('m'), m.get('a') or []
    if name == 'dialog':
        send({'ask': 1, 'dialog': {'kind': 'open'}})
        r = {'ok': True}
    elif name == 'report':
        r = {'ok': True, 'text': f'report for {args[0]}'}
    elif name in ('poll', 'quarantine_list'):
        r = []
    elif name == 'get_state':
        r = STATE
    else:
        r = {'ok': True}
    send({'id': m.get('id'), 'r': r})
