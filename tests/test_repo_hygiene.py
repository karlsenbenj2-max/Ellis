# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What may be published. The repository holds the app, its rules and the trained Aegis model, never the training
tools or data, keys, or anything personal. Runs on every release build, so a slip fails the build before publishing."""
import os
import re
import subprocess
import unittest

from tests import _env

ROOT = _env.ROOT

# Training stays private: its scripts, the downloaded feature sets and anything made from them.
TRAINING_NAMES = re.compile(r'(^|/)(aegis-train|train|sweep|vectorize|parity[^/]*|export|eval|dl-src|data)(/|\.py$|\.json$|$)',
                            re.I)
DATA_EXT = ('.npy', '.npz', '.parquet', '.feather', '.pkl', '.pickle', '.joblib', '.h5', '.hdf5', '.jsonl', '.lgb',
            '.ubj', '.arrow', '.db', '.sqlite', '.env', '.pem', '.key', '.pfx', '.p12')
MAX_BYTES = 20 * 1024 * 1024
# The only email addresses a published file may contain.
EMAIL_OK = {'karlsenbenj@gmail.com', 'noreply@anthropic.com', 'noreply@github.com'}
EMAIL_OK_DOMAINS = ('example.com', 'example.org', '.example', '.invalid', '127.0.0.1', 'users.noreply.github.com')
# Made-up user names used in tests, demo data and docs.
USER_OK = {'public', 'default', 'x', 'me', 'you', 'user', 'rowan', 'example', 'name', 'yourname', 'alex', 'sam'}
SECRET = re.compile(r'ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-ant-[A-Za-z0-9\-_]{20,}|AKIA[0-9A-Z]{16}'
                    r'|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[abp]-[A-Za-z0-9-]{10,}')
KEY_ASSIGN = re.compile(r'''(?i)(vt_key|mb_key|api[_-]?key|auth[_-]?key)\s*[=:]\s*['"]([0-9a-f]{32,})['"]''')


def tracked():
    try:
        out = subprocess.run(['git', '-C', ROOT, 'ls-files', '-z'], capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [p for p in out.decode('utf-8', 'replace').split('\0') if p]


@unittest.skipIf(tracked() is None, 'not a git checkout')
class Published(unittest.TestCase):
    def setUp(self):
        self.files = tracked()

    def texts(self):
        for p in self.files:
            full = os.path.join(ROOT, p)
            if p.endswith(('.png', '.ico', '.jpg', '.gif', '.zip')) or not os.path.isfile(full):
                continue
            with open(full, 'rb') as f:
                b = f.read()
            if b'\0' in b[:4096]:
                continue
            yield p, b.decode('utf-8', 'replace')

    def test_no_training_tools_or_data(self):
        bad = [p for p in self.files if TRAINING_NAMES.search(p) or p.lower().endswith(DATA_EXT)]
        self.assertEqual(bad, [], 'training material must stay out of the repository')

    def test_no_big_files(self):
        big = [p for p in self.files if os.path.isfile(os.path.join(ROOT, p))
               and os.path.getsize(os.path.join(ROOT, p)) > MAX_BYTES]
        self.assertEqual(big, [])

    def test_no_keys_or_tokens(self):
        hits = [(p, m.group(0)[:12] + '...') for p, t in self.texts() for m in SECRET.finditer(t)]
        hits += [(p, m.group(1)) for p, t in self.texts() for m in KEY_ASSIGN.finditer(t)]
        self.assertEqual(hits, [])

    def test_no_unexpected_email_addresses(self):
        found = set()
        for p, t in self.texts():
            for e in re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+\w', t):
                e = e.lower()
                if e not in EMAIL_OK and not e.endswith(EMAIL_OK_DOMAINS) and not re.search(r'\.(png|svg|js|css)$', e):
                    found.add((p, e))
        self.assertEqual(sorted(found), [])

    def test_no_real_user_folders(self):
        rx = re.compile(r'(?i)(?:[a-z]:\\\\?|/)(?:users|home)[\\/]+\\?([a-z0-9._-]+)')
        found = {(p, m.group(1)) for p, t in self.texts() for m in rx.finditer(t)
                 if m.group(1).lower() not in USER_OK and not m.group(1).startswith(('%', '$', '<'))}
        self.assertEqual(sorted(found), [])


if __name__ == '__main__':
    unittest.main()
