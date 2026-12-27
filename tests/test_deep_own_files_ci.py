# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis's own files in a scan, the release workflow, the packed engine, and texts that said more than Ellis does."""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tests import _env
import ellis_scan
import engine as E
import protect as P
import yararules as Y

SETTINGS = {'defender': False, 'online': False, 'aegis': False}


def read(*p):
    with open(os.path.join(_env.ROOT, *p), encoding='utf-8') as f:
        return f.read()


def rate(name, data):
    """The rating of one file's content, in memory."""
    r = E.new_result(name, len(data))
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r


class OwnFilesInAScan(unittest.TestCase):
    """The installed engine is a folder of readable files. A copy of some of them stands in for it here."""
    NAMES = ('engine.py', 'syscheck.py', os.path.join('yara_rules', 'ellis.yar'))

    def setUp(self):
        self.app = os.path.join(_env.work_dir('own'), 'app')
        os.makedirs(os.path.join(self.app, 'yara_rules'))
        self.list = {}
        for n in self.NAMES:
            shutil.copyfile(os.path.join(_env.ROOT, n), os.path.join(self.app, n))
            with open(os.path.join(self.app, n), 'rb') as f:
                self.list[n.replace(os.sep, '/')] = hashlib.sha256(f.read()).hexdigest()
        p = mock.patch.object(E, 'OWN_APP', os.path.normcase(os.path.realpath(self.app)))
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(E.set_own_text, '')

    def scan(self, *paths):
        return {os.path.basename(r['path']): r for r in E.scan_files(list(paths), SETTINGS)}

    def paths(self):
        return [os.path.join(self.app, n) for n in self.NAMES]

    def test_unchanged_files_of_the_running_engine_are_low(self):
        E.set_own_text(json.dumps(self.list))
        for n, r in self.scan(*self.paths()).items():
            self.assertEqual((r['level'], r['error'], bool(r.get('incomplete'))), ('low', '', False), n)
            self.assertIn('unchanged since its release', r['details']['part of Ellis'])

    def test_without_the_list_they_are_rated_like_any_file(self):
        self.assertEqual(self.scan(self.paths()[0])['engine.py']['level'], 'critical')
        for bad in ('', '[]', 'null', '{"engine.py": 5}', '{"engine.py": "x"}', 'not json'):
            E.set_own_text(bad)
            self.assertEqual(E.OWN_TEXT, {}, bad)

    def test_a_changed_file_is_checked_in_full(self):
        E.set_own_text(json.dumps(self.list))
        with open(self.paths()[0], 'ab') as f:
            f.write(b'\n# one more line\n')
        self.assertEqual(self.scan(self.paths()[0])['engine.py']['level'], 'critical')

    def test_a_copy_elsewhere_or_under_another_name_is_checked_in_full(self):
        E.set_own_text(json.dumps(self.list))
        for d, n in ((_env.work_dir('elsewhere'), 'engine.py'), (self.app, 'other.py'), (self.app, 'syscheck.py')):
            p = os.path.join(d, n)
            shutil.copyfile(os.path.join(_env.ROOT, 'engine.py'), p)
            self.assertEqual(self.scan(p)[n]['level'], 'critical', p)

    def test_the_other_checks_still_apply(self):
        E.set_own_text(json.dumps(self.list))
        with mock.patch.dict(E.IOCS, {'sha256': {self.list['engine.py']}}):
            r = self.scan(self.paths()[0])['engine.py']
        self.assertTrue(r['known_malware'])
        self.assertEqual(r['level'], 'critical')

    def test_what_was_read_decides_not_the_remembered_fingerprint(self):
        E.set_own_text(json.dumps(self.list))
        p = self.paths()[0]
        self.assertTrue(E.own_text(p, read_bytes(p), self.list['engine.py']))
        self.assertFalse(E.own_text(p, b'something else', self.list['engine.py']))

    def test_the_window_makes_the_list_and_the_engine_takes_it(self):
        cs = read('native', 'EllisNative', 'Engine', 'EngineClient.cs')
        self.assertIn('psi.Environment["ELLIS_OWN_TEXT"] = EngineInfo.Load().OwnText;', cs)
        self.assertIn('psi.Environment.Remove("ELLIS_OWN_TEXT");', cs)              # never one from outside
        self.assertIn("A.E.set_own_text(os.environ.pop('ELLIS_OWN_TEXT', ''))", read('native', 'engine', 'engine_host.py'))


def read_bytes(p):
    with open(p, 'rb') as f:
        return f.read()


class SelfTestSource(unittest.TestCase):
    def test_the_self_test_is_not_rated_as_one_of_its_samples(self):
        r = rate('selftest.py', read_bytes(os.path.join(_env.ROOT, 'selftest.py')))
        self.assertEqual((r['level'], [x for x in r['reasons'] if x[0] > 0]), ('low', []))

    def test_the_source_download_is_explained(self):
        for name in ('README.md', 'CONTRIBUTING.md'):
            self.assertRegex(read(name), r'(?i)scanners, Ellis included', name)

    def test_the_window_and_the_build_scripts_are_low(self):
        """The demo text of the window, joined from its pieces, was once a complete attack command: 52 points."""
        for folder in ('ui', os.path.join('installer', 'wizard'), 'native', '.'):
            for name in sorted(os.listdir(os.path.join(_env.ROOT, folder))):
                if name.endswith(('.js', '.html', '.ps1', '.sh')):
                    with self.subTest(name), open(os.path.join(_env.ROOT, folder, name), 'rb') as f:
                        r = rate(name, f.read())
                        self.assertLess(r['score'], 20, r['reasons'])


class Release(unittest.TestCase):
    def setUp(self):
        self.t = read('.github', 'workflows', 'release.yml')
        self.jobs = dict(re.findall(r'(?ms)^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|\Z)', self.t.split('\njobs:\n', 1)[1]))

    def test_publishing_a_built_draft_does_not_build_it_again(self):
        self.assertEqual(list(self.jobs), ['already', 'build', 'build-scan', 'publish'])
        for job in ('build', 'build-scan'):
            self.assertIn("    needs: already\n    if: needs.already.outputs.skip != 'true'\n", self.jobs[job], job)
        self.assertIn('    needs: [build, build-scan]\n', self.jobs['publish'])     # skipped with them
        self.assertNotIn('if: ', self.jobs['publish'])

    def test_the_check_finds_both_kinds_of_tags(self):
        """The tag of 1.8.6 had a message of its own, and the check stopped with "No commit found for SHA: tags/v1.8.6"."""
        self.assertIn('/commits/refs/tags/$TAG"', self.jobs['already'])
        self.assertNotIn('/commits/tags/', self.t)

    def test_the_check_only_reads_and_runs_none_of_the_code(self):
        job = self.jobs['already']
        for word in (': write', 'uses:', 'checkout', 'upload '):
            self.assertNotIn(word, job)
        self.assertIn('[ "$EVENT" = release ]', job)            # run by hand it always builds

    def test_the_check_finds_the_commit_where_the_publishing_job_writes_it(self):
        self.assertIn('grep -qF -- "/commit/$commit)" <<< "$notes"', self.jobs['already'])
        self.assertIn('/commit/$commit)', self.jobs['publish'])
        self.assertIn('leave that part in', self.t.split('\nname: ', 1)[0])        # and the steps say so

    def test_it_looks_for_every_file_the_release_gets(self):
        """The names in the check are the names the publishing job attaches."""
        job = self.jobs['already']
        for f in ('Ellis-Setup.exe', '"Ellis-Setup-${TAG#v}.exe"', 'aegis_model.json', 'SHA256.txt',
                  *(f'"ellis-scan-${{TAG#v}}-{p}.tar.gz"' for p in re.findall(r'plat: (\S+)', self.jobs['build-scan']))):
            self.assertIn(' ' + f, job)
        up = re.search(r'gh release upload (.*)', self.jobs['publish']).group(1)
        self.assertEqual(up.count('"dist\\') + up.count('@scan'), 5)

    def test_a_scanner_without_its_named_rules_is_not_published(self):
        self.assertIn("grep -q 'named rules (YARA) are not in use'", self.jobs['build-scan'])

    def test_the_packed_engine_is_compiled_so_that_it_stays_valid(self):
        self.assertRegex(read('native', 'build-engine.ps1'), r'-m compileall [^\n]*--invalidation-mode checked-hash ')


class ScannerSaysWhatIsMissing(unittest.TestCase):
    def run_scan(self, *args):
        out, err = io.StringIO(), io.StringIO()
        d = _env.work_dir('scanner')
        p = os.path.join(d, 'notes.txt')
        with open(p, 'w', encoding='utf-8') as f:
            f.write('Shopping list: milk, eggs, bread.\n')
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(ellis_scan, 'ask_agreement', return_value=True):
            rc = ellis_scan.main([*args, p])
        return rc, out.getvalue(), err.getvalue()

    def test_missing_rules_are_named_on_the_error_output(self):
        with mock.patch.object(Y, '_AVAILABLE', False):
            rc, out, err = self.run_scan('--json')
        self.assertEqual(rc, 0)
        self.assertIn('named rules (YARA) are not in use: ', err)
        self.assertEqual(json.loads(out)['level'], 'low')                       # the output for programs stays as it was

    def test_nothing_is_said_when_they_are_there(self):
        with mock.patch.object(Y, 'status', return_value=''):
            self.assertNotIn('named rules', self.run_scan()[2])


class TestFolders(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='sweep-', dir=_env.TMP)
        self.addCleanup(_env.remove_tree, self.d)

    def make(self, name, days):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.join(p, 'sub'))
        f = os.path.join(p, 'sub', 'read-only.txt')
        with open(f, 'w') as fh:
            fh.write('x')
        os.chmod(f, stat.S_IREAD)
        if os.name == 'nt':
            with open('\\\\?\\' + os.path.join(p, 'tool.exe.'), 'w') as fh:
                fh.write('x')
        old = time.time() - days * 86400
        os.utime(p, (old, old))
        return p

    def test_everything_in_a_test_folder_goes(self):
        p = self.make('one', 0)
        _env.remove_tree(p)
        self.assertFalse(os.path.exists(p))
        _env.remove_tree(p)                                     # already gone: no error

    def test_only_old_test_folders_are_cleared(self):
        old, new, other = self.make('ellis-tests-old1', 2), self.make('ellis-tests-new1', 0.5), self.make('somebody-else', 9)
        _env.clear_old_runs(self.d)
        self.assertEqual(sorted(os.listdir(self.d)), ['ellis-tests-new1', 'somebody-else'])
        for p in (old, new, other):
            _env.remove_tree(p)

    @unittest.skipUnless(os.name == 'nt', 'Windows refuses to rename a folder that is in use')
    def test_an_old_folder_in_use_stays_whole(self):
        p = self.make('ellis-tests-busy', 2)
        with open(os.path.join(p, 'sub', 'open.txt'), 'w'):
            old = time.time() - 2 * 86400
            os.utime(p, (old, old))
            _env.clear_old_runs(self.d)
            self.assertTrue(os.path.isfile(os.path.join(p, 'sub', 'read-only.txt')))
        _env.remove_tree(p)

    def test_a_stopped_run_is_cleared_by_a_later_one(self):
        """The whole way: a run that never reached its clean-up, then an ordinary run."""
        gone = self.make('ellis-tests-stopped', 2)
        env = {k: v for k, v in os.environ.items() if k not in ('ELLIS_TEST_DIR', 'ELLIS_DATA_DIR')}
        env.update(TEMP=self.d, TMP=self.d, TMPDIR=self.d, PYTHONDONTWRITEBYTECODE='1')
        subprocess.run([sys.executable, '-c', 'from tests import _env'], cwd=_env.ROOT, env=env, check=True, timeout=60)
        self.assertFalse(os.path.exists(gone))
        self.assertEqual(os.listdir(self.d), [])


class Texts(unittest.TestCase):
    def test_the_settings_say_how_deep_each_folder_is_watched(self):
        home = _env.work_dir('home')
        for n in ('Downloads', 'Desktop', 'Documents'):
            os.makedirs(os.path.join(home, n))
        with mock.patch.object(E, 'personal_dirs', side_effect=lambda *n: [os.path.join(home, x) for x in n]), \
                mock.patch.dict(os.environ, {'OneDrive': ''}):
            depth = {os.path.basename(p): d for p, d in P.watch_folders('downloads,desktop,documents') if p.startswith(home)}
        self.assertEqual(depth, {'Downloads': 2, 'Desktop': 1, 'Documents': 1})     # if this changes, so must the texts
        for p in (('native', 'EllisNative', 'Views', 'SettingsView.cs'), ('ui', 'index.html')):
            self.assertIn('in Downloads and the folders directly in it, and at the top level of Desktop, Documents and OneDrive.', read(*p), p)
        for p in (('native', 'EllisNative', 'Views', 'WelcomeView.cs'), ('ui', 'index.html')):
            self.assertIn('Folders in it are watched one level deep.', read(*p), p)
            self.assertIn('Folders on it are not watched.', read(*p), p)
        self.assertIn('Downloads is watched one folder deep', read('README.md'))

    def test_what_detections_says_about_unwanted_programs(self):
        homepage = b"path = 'google\\chrome\\user data'; key = 'restore_on_startup'\n"
        extension, offers = b'extensioninstallforcelist\n', b'special offer: recommended software\n'

        def level(text, signature=None):
            r = E.new_result('x', len(text))
            r['kind'] = 'pe'
            E.pup_checks(r, text)
            if signature:
                E.apply_signature(r, signature, '')
            E.finalize(r)
            return r['score'], r['level']
        for one in (homepage, extension, offers):
            self.assertEqual(level(one)[1], 'low')
        self.assertEqual(level(homepage + extension), (20, 'medium'))
        self.assertEqual(level(offers + extension), (18, 'low'))
        self.assertEqual(level(offers + extension, 'NotSigned'), (23, 'medium'))
        t = read('DETECTIONS.md')
        self.assertIn('One alone stays Low; two can already make a file Medium', t)
        self.assertNotIn('one or two of them stay Low', t)


if __name__ == '__main__':
    unittest.main()
