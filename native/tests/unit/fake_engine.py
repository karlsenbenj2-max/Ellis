# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A stand-in for the Ellis engine, for the native window's tests: it answers calls with fixed data and does nothing."""
import json
import sys
import threading
import time

lock = threading.Lock()


def send(o):
    with lock:
        sys.stdout.write(json.dumps(o) + '\n')
        sys.stdout.flush()


STATE = {'realtime_on': True, 'protection': {'state': 'protected', 'problems': []}, 'settings': {}, 'quarantine_count': 0,
         'rules_agreed': True, 'first_run': False, 'version': '0.0.0', 'started_hidden': True}

slow = 0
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
    elif name == 'poll':
        r = []
    elif name == 'quarantine_list':
        r = [{'id': f'q{i}', 'name': 'x'} for i in range(STATE['quarantine_count'])]
    elif name == 'hold':                        # this many items in quarantine from now on
        STATE['quarantine_count'], r = args[0], {'ok': True}
    elif name == 'quarantine_restore':          # "restored" to the path given as the id
        r = {'ok': True, 'dest': args[0]}
    elif name == 'slow':                        # the next get_state takes this many seconds
        slow, r = args[0], {'ok': True}
    elif name == 'get_state':
        time.sleep(slow)
        slow, r = 0, STATE
    elif name == 'quarantine':                  # as the engine: at most 1000 at once
        r = [{'id': i, 'ok': True} for i in args[0][:1000]]
    else:
        r = {'ok': True}
    send({'id': m.get('id'), 'r': r})
