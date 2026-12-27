# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What is inside engine.zip, for native/EllisNative/Engine/EngineInfo.cs. Run by native/build-engine.ps1:
    pack_info.py <engine.zip> <engine-info.json>

Ellis needs this at every start and the zip itself only after an update, so the zip can stay out of memory:
    sha256   of the zip
    files    {"path": size}: whether the unpacked engine is still whole
    own      {"engine.py": "sha256"}: the engine's own text files. Its rules contain the words they look for, so a Full
             scan rated Ellis's own files Critical; the engine skips its text rules for a file that is exactly one of these."""
import hashlib
import json
import sys
import zipfile


def info(path):
    with open(path, 'rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    files, own = {}, {}
    with zipfile.ZipFile(path) as z:
        for e in z.infolist():
            n = e.filename.replace('\\', '/')
            if n.endswith('/'):
                continue
            files[n] = e.file_size
            if n.startswith('app/') and n.endswith(('.py', '.yar', '.txt')):
                own[n[4:]] = hashlib.sha256(z.read(e)).hexdigest()
    return {'sha256': digest, 'files': files, 'own': own}


if __name__ == '__main__':
    with open(sys.argv[2], 'w', encoding='utf-8') as out:
        json.dump(info(sys.argv[1]), out, separators=(',', ':'))
