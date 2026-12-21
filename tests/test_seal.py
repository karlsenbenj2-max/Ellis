# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis notices when its allow list, settings, restored list or scan cache were changed by something other than
Ellis (seal.py). Everything here happens in the tests' own temporary data folder."""
import json
import os
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P
import seal


@unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
class Seal(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('seal')
        p = mock.patch.object(seal, 'ENABLED', True)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(seal.take_events)
        self.addCleanup(seal._key.clear)
        self.f = os.path.join(self.d, 'x.json')

    def write(self, data):
        seal.about_to_write(self.f, data)
        with open(self.f, 'wb') as f:
            f.write(data)

    def test_a_file_ellis_wrote_is_ok_and_an_edit_is_noticed(self):
        self.write(b'[1]')
        self.assertEqual(seal.check(self.f), seal.OK)
        with open(self.f, 'wb') as f:
            f.write(b'[1, 2]')
        with mock.patch.object(seal.time, 'sleep'):
            self.assertEqual(seal.check(self.f), seal.CHANGED)

    def test_before_sealing_began_there_is_nothing_to_compare(self):
        with open(self.f, 'wb') as f:
            f.write(b'[1]')
        self.assertEqual(seal.check(self.f), seal.UNSEALED)
        seal.seal_now(self.f)
        self.assertEqual(seal.check(self.f), seal.OK)

    def test_a_missing_file_is_ok_and_a_deleted_seal_is_a_change(self):
        self.assertEqual(seal.check(self.f), seal.OK)
        self.write(b'[1]')
        os.remove(self.f + '.seal')
        with mock.patch.object(seal.time, 'sleep'):
            self.assertEqual(seal.check(self.f), seal.CHANGED)

    def test_the_version_before_the_last_write_still_fits(self):
        """Another Ellis process reading between the seal and the swap, or a crash there, is not a change."""
        self.write(b'[1]')
        seal.about_to_write(self.f, b'[1, 2]')                 # sealed, but the file has not been swapped in yet
        self.assertEqual(seal.check(self.f), seal.OK)

    def test_two_writes_that_failed_do_not_make_the_file_look_changed(self):
        self.write(b'[1]')
        for new in (b'[2]', b'[3]', b'[4]'):                    # sealed each time, but the swap was refused
            seal.about_to_write(self.f, new)
        self.assertEqual(seal.check(self.f), seal.OK)
        self.write(b'[5]')
        with open(self.f + '.seal') as f:
            self.assertEqual(len(f.read().split()), 2)
        with open(self.f, 'wb') as f:
            f.write(b'[2]')                                     # never on disk by Ellis's hand, and no longer in the seal
        with mock.patch.object(seal.time, 'sleep'):
            self.assertEqual(seal.check(self.f), seal.CHANGED)

    def test_a_file_that_cannot_be_read_keeps_all_its_fingerprints(self):
        self.write(b'[1]')
        real = open

        def refused(p, *a, **k):
            if p == self.f:
                raise PermissionError(13, 'in use')
            return real(p, *a, **k)
        with mock.patch('builtins.open', refused):
            seal.about_to_write(self.f, b'[2]')
            seal.about_to_write(self.f, b'[3]')
        self.assertEqual(seal.check(self.f), seal.OK)

    def test_writing_does_not_approve_a_change_made_outside(self):
        self.write(b'[1]')
        with open(self.f, 'wb') as f:
            f.write(b'[666]')
        seal.about_to_write(self.f, b'[2]')                     # and the swap is refused
        with mock.patch.object(seal.time, 'sleep'):
            self.assertEqual(seal.check(self.f), seal.CHANGED)

    def test_the_key_is_not_stored_readable_and_a_forged_seal_fails(self):
        self.write(b'[1]')
        with open(os.path.join(self.d, seal.KEY_NAME), encoding='ascii') as f:
            self.assertTrue(f.read().startswith(seal.PREFIX))
        import hashlib
        with open(self.f, 'wb') as f:
            f.write(b'[9]')
        with open(self.f + '.seal', 'w', encoding='ascii') as f:
            f.write(hashlib.sha256(b'[9]').hexdigest() + '\n')  # a plain hash is not the keyed fingerprint
        with mock.patch.object(seal.time, 'sleep'):
            self.assertEqual(seal.check(self.f), seal.CHANGED)

    def test_a_key_that_cannot_be_read_is_replaced_on_the_next_write(self):
        self.write(b'[1]')
        seal._key.clear()
        with open(os.path.join(self.d, seal.KEY_NAME), 'w', encoding='ascii') as f:
            f.write(seal.PREFIX + 'AAAA')
        with mock.patch.object(seal.time, 'sleep'):
            self.assertEqual(seal.check(self.f), seal.CHANGED)
        self.write(b'[2]')
        self.assertEqual(seal.check(self.f), seal.OK)

    def test_switched_off_it_does_nothing(self):
        with mock.patch.object(seal, 'ENABLED', False):
            self.write(b'[1]')
            self.assertFalse(os.path.exists(self.f + '.seal'))
            self.assertEqual(seal.check(self.f), seal.OK)


@unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
class EllisFiles(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('sealfiles')
        for obj, name, value in ((E, 'ALLOW_FILE', os.path.join(self.d, 'allowed.json')),
                                 (E, 'CACHE_FILE', os.path.join(self.d, 'scan-cache.json')),
                                 (E, 'APP_DIR', self.d), (P, 'SETTINGS_FILE', os.path.join(self.d, 'settings.json')),
                                 (P, 'SCRUB_MARK', os.path.join(self.d, '.keys-cleaned')),
                                 (seal, 'ENABLED', True), (seal.time, 'sleep', lambda s: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        for box, key in ((E._allow, 'items'), (E._fc, 'data')):
            p = mock.patch.dict(box, {key: None})
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(seal.take_events)
        self.addCleanup(seal._key.clear)

    def test_an_allow_list_edited_outside_ellis_is_not_used_and_is_kept(self):
        target = os.path.join(self.d, 'tool.exe')
        E.allow_add('file', target, 'ab' * 32)
        E._allow['items'] = None
        self.assertEqual(len(E.allow_items()), 1)               # as Ellis wrote it: used
        with open(E.ALLOW_FILE, encoding='utf-8') as f:
            items = json.load(f)
        items.append({'id': 'evil', 'kind': 'folder', 'path': 'C:\\'})
        with open(E.ALLOW_FILE, 'w', encoding='utf-8') as f:
            json.dump(items, f)
        E._allow['items'] = None
        self.assertEqual(E.allow_items(), [])
        (path, kept), = seal.take_events()
        self.assertEqual(path, E.ALLOW_FILE)
        self.assertTrue(os.path.isfile(kept))                   # moved aside, not deleted
        self.assertFalse(os.path.exists(E.ALLOW_FILE))
        E.allow_add('file', target, 'ab' * 32)                  # and the list works again afterwards
        E._allow['items'] = None
        self.assertEqual(len(E.allow_items()), 1)
        self.assertEqual(seal.take_events(), [])

    def test_a_list_from_before_sealing_is_taken_over_as_it_is(self):
        with open(E.ALLOW_FILE, 'w', encoding='utf-8') as f:
            json.dump([{'id': 'a', 'kind': 'folder', 'path': 'C:\\Tools\\mine'}], f)
        self.assertEqual(len(E.allow_items()), 1)
        self.assertEqual(seal.check(E.ALLOW_FILE), seal.OK)
        self.assertEqual(seal.take_events(), [])

    def test_a_cache_edited_outside_ellis_is_not_believed(self):
        with E._fc_lock:
            E._fcache()['k'] = [1]
            E._fc['dirty'] = 1
        E.cache_save()
        E._fc['data'] = None
        self.assertIn('k', E._fcache())
        with open(E.CACHE_FILE, 'w', encoding='utf-8') as f:
            json.dump({'v': 1, 'f': {'planted': [1]}}, f)
        E._fc['data'] = None
        self.assertEqual(E._fcache(), {})
        self.assertEqual(seal.take_events(), [(E.CACHE_FILE, 'cache')])

    def test_settings_edited_outside_ellis_are_used_and_reported_once(self):
        s = dict(P.DEFAULTS)
        P.save_settings(s)
        P.load_settings()
        self.assertEqual(seal.take_events(), [])
        with open(P.SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump(dict(s, auto_quarantine=False), f)
        self.assertIs(P.load_settings()['auto_quarantine'], False)
        self.assertEqual(seal.take_events(), [(P.SETTINGS_FILE, 'settings')])
        P.load_settings()
        self.assertEqual(seal.take_events(), [])

    def test_a_restored_list_edited_outside_ellis_is_not_believed(self):
        sha = 'cd' * 32
        P.restored_add(sha)
        self.assertTrue(P.was_restored(sha))
        with open(P._restored_path(), 'w', encoding='utf-8') as f:
            json.dump({sha: 'x', 'ef' * 32: 'planted'}, f)
        self.assertFalse(P.was_restored('ef' * 32))
        (path, kept), = seal.take_events()
        self.assertTrue(os.path.isfile(kept))


if __name__ == '__main__':
    unittest.main()


@unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
class Upgrade(unittest.TestCase):
    """1.4.0 began sealing with whichever file it read first. That made the key, and every other file from the
    version before then looked as if its seal had been deleted: the allow list and the restored list were set aside
    on the first start after an upgrade."""

    def setUp(self):
        self.d = _env.work_dir('sealupgrade')
        for target, name, value in ((E, 'APP_DIR', self.d), (E, 'ALLOW_FILE', os.path.join(self.d, 'allowed.json')),
                                    (E, 'CACHE_FILE', os.path.join(self.d, 'scan-cache.json')),
                                    (P, 'SETTINGS_FILE', os.path.join(self.d, 'settings.json')),
                                    (seal, 'ENABLED', True), (seal.time, 'sleep', lambda s: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        seal._key.clear()
        del seal.EVENTS[:]
        self.addCleanup(seal._key.clear)
        self.files = {}
        for name, text in (('settings.json', '{"defender": true}'), ('allowed.json', '[{"sha256": "' + 'a' * 64 + '"}]'),
                           ('restored.json', '{}'), ('scan-cache.json', '{}')):
            self.files[name] = os.path.join(self.d, name)
            with open(self.files[name], 'w', encoding='utf-8') as f:
                f.write(text)

    def test_every_file_from_the_version_before_is_taken_over_together(self):
        seal.seal_now(self.files['settings.json'])              # what the first read of the settings does
        for name, path in self.files.items():
            self.assertEqual(seal.check(path), seal.OK, name)
        self.assertEqual(seal.EVENTS, [])
        self.assertEqual([n for n in os.listdir(self.d) if '.changed-' in n], [])

    def test_an_edit_after_the_take_over_is_still_noticed(self):
        seal.seal_now(self.files['settings.json'])
        with open(self.files['allowed.json'], 'w', encoding='utf-8') as f:
            f.write('[{"sha256": "' + 'b' * 64 + '"}]')
        self.assertEqual(seal.check(self.files['allowed.json']), seal.CHANGED)

    def test_a_seal_deleted_later_is_still_a_change(self):
        seal.seal_now(self.files['settings.json'])
        os.remove(self.files['restored.json'] + '.seal')
        self.assertEqual(seal.check(self.files['restored.json']), seal.CHANGED)
