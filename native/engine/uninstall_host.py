# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The parts of the uninstaller that need Ellis's own Python code (installer/uninstall.py), for the native
uninstaller: it runs  ellis-engine.exe -X utf8 app\\uninstall_host.py <command> <data folder>  and reads one JSON line.

  info     <data>   {"hardening": {"backup", "script", "folder"} | null}
  release  <data>   {"freed": n, "stuck": [paths], "unread": text}   lets files Gatekeeper stopped from starting run
                                                         again; unread: why its list could not be read ("" = it could)
  undo     <data>   {"rc": n}                            undoes Windows hardening (Windows asks for permission);
                                                         0 = done, 1223 = the prompt was declined
"""
import glob
import json
import os
import re
import sys
import time


def hardening_info(dd):
    hd = os.path.join(dd, 'hardening')
    try:
        import hardening as H
        backup = H.harden_backup_exists(hd)
    except Exception:                               # never let this stop the uninstall
        backup = False
    return {'backup': backup, 'script': backup, 'folder': hd} if backup else None


def release_gatekeeper(dd):
    import gatelock
    main = os.path.join(dd, 'gatekeeper.json')
    text, why = '', ''
    for wait in (0, 0.5, 1, 2):                     # the engine that was just closed, or a backup, can still have it open
        time.sleep(wait)
        try:
            with open(main, encoding='utf-8-sig', errors='replace') as f:
                text, why = f.read(), ''
            break
        except FileNotFoundError:
            break
        except OSError as e:
            why = e.strerror or str(e)
    state = None
    if text:
        try:
            state = json.loads(text)
        except ValueError:
            pass
        if not isinstance(state, dict):
            state, why = None, 'the list is damaged'
    done, left, _ = gatelock.release(state or {})   # also lets go any program that was still paused
    # The file names in a damaged list, and in one Ellis put aside earlier, are read as text. Taking the entry off a file
    # that does not have it changes nothing.
    old = [text] if text and state is None else []
    for p in glob.glob(glob.escape(main) + '.changed-*'):
        try:
            with open(p, encoding='utf-8-sig', errors='replace') as f:
                old.append(f.read())
        except OSError:
            pass
    for p in {p for t in old for p in saved_paths(t)}:
        if os.path.isfile(p) and gatelock.has(p):
            if gatelock.remove(p)[0]:
                done += 1
            elif p not in left:
                left.append(p)
    return {'freed': done, 'stuck': left, 'unread': why}


def saved_paths(text):
    out = set()
    for m in re.findall(r'"path"\s*:\s*("(?:[^"\\]|\\.)*")', text):
        try:
            p = json.loads(m)
        except ValueError:
            continue
        if re.match(r'^[A-Za-z]:\\', p):
            out.add(p)
    return out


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
