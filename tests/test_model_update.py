# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Aegis model updates without a new version of Ellis. GitHub is never contacted: the release answer and the
downloads are fixed test data."""
import datetime
import hashlib
import json
import os
import unittest
from unittest import mock

from tests import _env
import aegis
import updater as U

FOLDER = U.DOWNLOAD_PREFIX + 'v1.4.0/'


def release(with_model=True, model_url=None):
    assets = [{'name': 'SHA256.txt', 'browser_download_url': FOLDER + 'SHA256.txt'}]
    if with_model:
        assets.append({'name': 'aegis_model.json', 'browser_download_url': model_url or FOLDER + 'aegis_model.json'})
    return {'tag_name': 'v1.4.0', 'assets': assets, 'body': ''}


FIRST_MODEL_SHA256 = '4be32714bc44e10a94ec81aad3f5dbeba05674ec01943b221eb4485b971b8b6e'   # shipped in 1.3.0, no date


def model_blob(released='2027-01-15', **change):
    with open(aegis.MODEL_FILE, 'rb') as f:
        d = json.loads(f.read())
    d.pop('released', None)
    if released is not None:
        d['released'] = released
    d.update(change)
    return json.dumps(d).encode()


class ModelUpdate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.newer = model_blob()

    def setUp(self):
        self.dir = os.path.join(_env.work_dir('models'), 'models')
        aegis._active = None

    def tearDown(self):
        aegis._active = None

    def fetch(self, blob, listed=None):
        sha = listed or hashlib.sha256(blob).hexdigest()
        calls = []

        def get(url, limit, accept):
            calls.append(url)
            return f'{sha}  aegis_model.json\n'.encode() if url.endswith('SHA256.txt') else blob
        info = U.parse_release(release(), '1.3.0')
        with mock.patch.object(U, '_get', side_effect=get):
            res = U.update_model(info, self.dir, aegis.active_sha256())
        return res, calls

    def test_release_lists_the_model(self):
        self.assertEqual(U.parse_release(release(), '1.3.0')['model']['url'], FOLDER + 'aegis_model.json')
        self.assertIsNone(U.parse_release(release(False), '1.3.0')['model'])
        with self.assertRaises(U.UpdateError):
            U.parse_release(release(model_url='https://example.invalid/aegis_model.json'), '1.3.0')

    def test_newer_model_is_installed_and_used(self):
        res, _ = self.fetch(self.newer)
        self.assertEqual(res, {'ok': True, 'updated': True})
        self.assertEqual(aegis.active_model().meta['released'], '2027-01-15')
        self.assertEqual(aegis.active_sha256(), hashlib.sha256(self.newer).hexdigest())
        aegis._active = None                                    # as after a restart
        self.assertTrue(aegis.use_downloaded(self.dir))

    def test_wrong_hash_is_refused(self):
        res, _ = self.fetch(self.newer, listed='0' * 64)
        self.assertFalse(res['ok'])
        self.assertFalse(os.path.exists(os.path.join(self.dir, 'aegis_model.json')))
        self.assertIsNone(aegis._active)

    def test_model_for_another_version_is_not_used(self):
        res, _ = self.fetch(model_blob(n_features=7))
        self.assertFalse(res['updated'])
        self.assertIn('does not fit', res['note'])
        self.assertIsNone(aegis._active)

    def test_older_model_is_not_used(self):
        self.fetch(self.newer)
        res, _ = self.fetch(model_blob('2026-06-01'))
        self.assertFalse(res['updated'])
        self.assertEqual(aegis.active_model().meta['released'], '2027-01-15')

    def test_release_stamp_sorts_in_time_order(self):
        utc = datetime.timezone.utc
        early = aegis.release_stamp(datetime.datetime(2027, 1, 15, 3, 4, 5, tzinfo=utc))
        late = aegis.release_stamp(datetime.datetime(2027, 1, 15, 21, 0, 0, tzinfo=utc))
        self.assertEqual(early, '2027-01-15T03:04:05Z')
        self.assertLess(early, late)                            # two models on one day still have an order
        self.assertLess('2027-01-15', early)                    # and a date alone sorts before any time that day
        self.assertLess(late, '2027-01-16')
        there = datetime.timezone(datetime.timedelta(hours=10, minutes=30))
        self.assertEqual(aegis.release_stamp(datetime.datetime(2027, 1, 15, 13, 34, 5, tzinfo=there)), early)

    def test_model_stamped_by_the_export_tool_is_installed(self):
        """The export tool writes aegis.release_stamp() into every model. Without it no retrained model could ever
        replace the one in use: each was downloaded and then refused as "not newer"."""
        stamp = aegis.release_stamp()
        res, _ = self.fetch(model_blob(stamp))
        self.assertEqual(res, {'ok': True, 'updated': True})
        self.assertEqual(aegis.active_model().meta['released'], stamp)

    def test_model_without_a_usable_date_is_refused(self):
        for released in (None, '', '15/01/2027', 'tomorrow', '2027-1-5', 20270115):
            res, _ = self.fetch(model_blob(released))
            self.assertFalse(res['updated'], released)
            self.assertIn('does not say when it was released', res['note'])
            self.assertIsNone(aegis._active)

    def test_a_retrained_bundled_model_carries_a_release_date(self):
        """The model published with a release is the bundled one, so a retrained model must carry a date before it
        is bundled. Only the first model (1.3.0) has none; any dated model counts as newer than it."""
        if aegis.MODEL_SHA256 != FIRST_MODEL_SHA256:
            self.assertTrue(aegis._released(aegis.load_model()),
                            'aegis_model.json has no "released" date: export it again with export.py')

    def test_same_model_is_not_downloaded(self):
        self.fetch(self.newer)
        res, calls = self.fetch(self.newer)
        self.assertEqual(res, {'ok': True, 'updated': False})
        self.assertEqual(len(calls), 1)                         # only SHA256.txt

    def test_changed_file_on_disk_is_ignored(self):
        self.fetch(self.newer)
        with open(os.path.join(self.dir, 'aegis_model.json'), 'ab') as f:
            f.write(b' ')
        aegis._active = None
        self.assertFalse(aegis.use_downloaded(self.dir))
        self.assertEqual(aegis.active_sha256(), aegis.MODEL_SHA256)


if __name__ == '__main__':
    unittest.main()
