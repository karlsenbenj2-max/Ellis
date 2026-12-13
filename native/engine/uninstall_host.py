# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The parts of the uninstaller that need Ellis's own Python code (installer/uninstall.py), for the native
uninstaller: it runs  ellis-engine.exe -X utf8 app\\uninstall_host.py <command> <data folder>  and reads one JSON line.

  info     <data>   {"hardening": {"backup", "script", "folder"} | null}
  release  <data>   {"freed": n, "stuck": [paths]}       lets files Gatekeeper stopped from starting run again
  undo     <data>   {"rc": n}                            undoes Windows hardening (Windows asks for permission);
                                                         0 = done, 1223 = the prompt was declined
"""
import json
import os
import sys


def hardening_info(dd):
    hd = os.path.join(dd, 'hardening')
    try:
        import hardening as H
        backup = H.harden_backup_exists(hd)
    except Exception:                               # never let this stop the uninstall
        backup = False
    return {'backup': backup, 'script': backup, 'folder': hd} if backup else None


def release_gatekeeper(dd):
    try:
        with open(os.path.join(dd, 'gatekeeper.json'), encoding='utf-8') as f:
            locks = json.load(f).get('locks') or {}
        paths = [v.get('path') for v in locks.values() if isinstance(v, dict) and isinstance(v.get('path'), str)]
    except (OSError, ValueError, AttributeError):
        return {'freed': 0, 'stuck': []}
    import gatelock
    done, left = 0, []
    for p in paths:
        if not os.path.isfile(p) or not gatelock.has(p):
            continue
        if gatelock.remove(p)[0]:
            done += 1
        else:
            left.append(p)
    return {'freed': done, 'stuck': left}


def undo_hardening(dd):
    """As uninstall.undo_hardening: the undo runs as administrator from memory, no script file on disk."""
    import hardening as H
    import elevate as V
    folder = os.path.join(dd, 'hardening')
    state, val = V.run_as_admin(H.build_undo_script(folder), wait=900)
    if state == 'done':
        H.retire_legacy_backup(folder)
    return {'rc': 1223 if state == 'cancelled' else val if state == 'done' else -1, 'state': state}


def main(argv):
    if len(argv) != 2 or argv[0] not in ('info', 'release', 'undo'):
        print(json.dumps({'error': 'usage: info|release|undo <data folder>'}))
        return 2
    cmd, dd = argv
    try:
        out = {'info': lambda: {'hardening': hardening_info(dd)}, 'release': lambda: release_gatekeeper(dd),
               'undo': lambda: undo_hardening(dd)}[cmd]()
    except Exception as e:                          # reported, never raised
        out = {'error': f'{type(e).__name__}: {e}'}
    print(json.dumps(out))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
