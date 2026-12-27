# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What may be published. The repository holds the app, its rules and the trained Aegis model, never the training
tools or data, keys, or anything personal. Runs on every release build, so a slip fails the build before publishing."""
import ast
import collections
import glob
import hashlib
import os
import re
import subprocess
import unittest

from tests import _env

ROOT = _env.ROOT

# Training stays private. Any file or folder whose name has one of these words as a part (aegis_train.py,
# tools/train-aegis.py, sweep_lr.py, vectorize_pe.py, evaluate.py, ember2024/...), and a top-level data/ folder.
TRAINING_NAMES = re.compile(r'(^|[/_.-])(train|training|trainer|sweep|vectorize|vectorizer|vectoriser|parity|evaluate'
                            r'|eval|ember|ember2024|thrember|dl-src|hyperparams?)([/_.-]|$)|^data/', re.I)
DATA_EXT = ('.csv', '.tsv', '.npy', '.npz', '.parquet', '.feather', '.pkl', '.pickle', '.joblib', '.h5', '.hdf5',
            '.jsonl', '.lgb', '.ubj', '.arrow', '.db', '.sqlite', '.env', '.pem', '.key', '.pfx', '.p12')
MAX_BYTES = 20 * 1024 * 1024
# The only email addresses a published file may contain, and the reserved example domains used in tests.
EMAIL_OK = {'karlsenbenj@gmail.com', 'noreply@github.com'}
EMAIL_OK_DOMAINS = ('example.com', 'example.org', 'example', 'invalid', '127.0.0.1', 'users.noreply.github.com')
# Notices of .NET, WPF, Windows Forms and Python, as their authors published them. Those authors put their own addresses
# in, and the licences say the notices stay as they are. Only the exact text (SHA-256) is let through, so nothing can be
# added to these files unseen. A new .NET or Python needs new pins: read what changed first.
NOTICES = {
    'licenses/dotnet-THIRD-PARTY-NOTICES.txt':
        '5ed09a1ca2a44d77d205c5d0a07dced30ca4fb95bd1874760ba646e8c3c7daff',
    'licenses/python-incorporated-software.txt':
        '952ac05720d7f1dcb63589b35eb0931b1442eb250230a4ad31198eddf0ad6abc',
    'licenses/winforms-THIRD-PARTY-NOTICES.txt':
        'e030b56ede0ab00da002d4181fef6afc07e3f6adad80aff33c68599b1d2a415c',
    'licenses/wpf-THIRD-PARTY-NOTICES.txt':
        '55fcac28c047e0d453d91d091501929349566262901566d222590b6986386f57',
}
# Made-up user names used in tests, demo data and docs.
USER_OK = {'public', 'default', 'x', 'me', 'you', 'user', 'rowan', 'example', 'name', 'yourname', 'alex', 'sam'}
SECRET = re.compile(r'gh[opsur]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-ant-[A-Za-z0-9\-_]{20,}'
                    r'|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[abp]-[A-Za-z0-9-]{10,}')
# A key or token written as a value, quoted or not (Python, JSON, .ini, YAML).
KEY_ASSIGN = re.compile(r'''(?i)\b(vt_key|mb_key|api[_-]?key|auth[_-]?key|access[_-]?token|secret)['"]?\s*[=:]\s*'''
                        r'''['"]?([0-9a-z_\-]{32,})''')
EMAIL = re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}|[\w.+-]+@127\.0\.0\.1', re.I)
# The start of a real profile path: C:\Users\name (one or two backslashes) or /home/name, /Users/name - but not
# a URL path such as https://api.github.com/users/octocat.
USER_DIR = re.compile(r'(?i)(?:\b[a-z]:\\{1,2}users\\{1,2}|(?<![\w./:-])/(?:home|users)/)([a-z0-9._-]+)')


def tracked():
    try:
        out = subprocess.run(['git', '-C', ROOT, 'ls-files', '-z'], capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [p for p in out.decode('utf-8', 'replace').split('\0') if p]


def email_ok(e):
    e = e.lower()
    dom = e.rsplit('@', 1)[1]
    return e in EMAIL_OK or any(dom == d or dom.endswith('.' + d) for d in EMAIL_OK_DOMAINS)


def notice_ok(path, text):
    pin = NOTICES.get(path)
    return bool(pin) and hashlib.sha256(text.replace('\r\n', '\n').encode('utf-8')).hexdigest() == pin


def decode(b):
    if b[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return b.decode('utf-16', 'replace')
    if b'\0' in b[:4096]:
        return None                                 # binary
    return b.decode('utf-8', 'replace')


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
                t = decode(f.read())
            if t is not None:
                yield p, t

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
        found = {(p, e) for p, t in self.texts() for e in EMAIL.findall(t)
                 if not email_ok(e) and not re.search(r'\.(png|svg|js|css)$', e, re.I) and not notice_ok(p, t)}
        self.assertEqual(sorted(found), [])

    def test_source_files_carry_licence_and_copyright_lines(self):
        """Source files start with an SPDX licence line and a copyright line. Files that can't carry a comment are
        covered by REUSE.toml instead."""
        missing = []
        for p, t in self.texts():
            if p.endswith(('.py', '.sh', '.ps1', '.js', '.css', '.html', '.yar')):
                head = '\n'.join(t.splitlines()[:6])
                if 'SPDX-License-Identifier: ' not in head or \
                        not re.search(r'Copyright \(C\) \d{4} \w|SPDX-FileCopyrightText: \d{4} \w', head):
                    missing.append(p)
        self.assertEqual(missing, [])

    def test_no_real_user_folders(self):
        found = {(p, m.group(1)) for p, t in self.texts() for m in USER_DIR.finditer(t)
                 if m.group(1).lower() not in USER_OK}
        self.assertEqual(sorted(found), [])

    def test_no_name_is_given_twice(self):
        """A second pattern or function of the same name at the top of a module silently replaces the first (this happened)."""
        for path in glob.glob(os.path.join(ROOT, '*.py')):
            with open(path, encoding='utf-8') as f:
                body = ast.parse(f.read()).body
            seen = collections.defaultdict(list)
            for x in body:
                if isinstance(x, (ast.FunctionDef, ast.ClassDef)):
                    seen[x.name].append(x.lineno)
                elif isinstance(x, ast.Assign):
                    used = {y.id for y in ast.walk(x.value) if isinstance(y, ast.Name)}
                    for y in (y for t in x.targets for y in ast.walk(t) if isinstance(y, ast.Name) and isinstance(y.ctx, ast.Store)):
                        if y.id not in used:                                    # (NAME = NAME | {...} builds on the first)
                            seen[y.id].append(x.lineno)
            with self.subTest(os.path.basename(path)):
                self.assertEqual({k: v for k, v in seen.items() if len(v) > 1}, {})


class Patterns(unittest.TestCase):
    """The checks catch what they are meant to, and leave ordinary files alone."""

    def test_training_names(self):
        for p in ('aegis_train.py', 'tools/train-aegis.py', 'sweep_lr.py', 'vectorize_pe.py', 'evaluate.py',
                  'ember2024/x.json', 'data/x.bin', 'aegis-train/README.md', 'hyperparams.json'):
            self.assertTrue(TRAINING_NAMES.search(p) or p.endswith(DATA_EXT), p)
        for p in ('aegis.py', 'aegis_model.json', 'tests/test_aegis.py', 'tests/data/sample.txt', 'constraint.py',
                  'retrain_notes_template.md'.replace('retrain', 'rewrite'), 'ui/app.js', 'export_report.md'):
            self.assertFalse(TRAINING_NAMES.search(p), p)

    def test_keys(self):
        for t in ('api_key = ' + 'a' * 40, 'vt_key: "' + 'f' * 64 + '"', '"mb_key": "' + 'b' * 48 + '"',
                  'access_token=' + 'c' * 40, 'gho_' + 'x' * 36):
            self.assertTrue(SECRET.search(t) or KEY_ASSIGN.search(t), t)
        self.assertFalse(KEY_ASSIGN.search("api_key = ''"))

    def test_emails(self):
        self.assertTrue(email_ok('a@sub.example.com'))
        self.assertTrue(email_ok('42001@example.invalid'))
        self.assertFalse(email_ok('x@' + 'notexample.com'))
        self.assertFalse(email_ok('someone@' + 'gmail.com'))

    def test_notices(self):
        for p in NOTICES:
            with open(os.path.join(ROOT, p), encoding='utf-8') as f:
                t = f.read()
            self.assertTrue(notice_ok(p, t), p)
            self.assertFalse(notice_ok(p, t + 'one more line'), p)
            self.assertFalse(notice_ok('README.md', t))

    def test_user_folders(self):
        # Built in pieces so this file doesn't trip its own check.
        sample = 'C:\\Users\\' + 'jane\\Desktop and /home/' + 'bob/x and /Users/' + 'kim/y'
        self.assertEqual(USER_DIR.findall(sample), ['jane', 'bob', 'kim'])
        self.assertEqual(USER_DIR.findall('https://api.github.com/users/octocat and https://x.org/home/index.html'), [])


if __name__ == '__main__':
    unittest.main()
