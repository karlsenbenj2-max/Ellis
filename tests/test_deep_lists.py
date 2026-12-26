# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The threat lists, the starter list and the allow list: lists that were changed, cut off, busy or half loaded, and
allowed files inside allowed folders. Nothing goes online: every download is fixed text made up here."""
import datetime
import http.client
import io
import json
import os
import unittest
from unittest import mock

from tests import _env
import app as A
import ellis_scan
import engine as E
import protect as P
import seal
import streak

KEY = 'TEST-abusech-key-0123456789'
H1, H2 = 'a' * 64, 'b' * 64
NO_TF = {}, set(), {}, {}


def put(path, data):
    with open(path, 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode('utf-8'))
    return path


def lists(**k):
    return dict({'meta': {}, 'sha256': {}, 'urls': {}, 'domains': {}, 'c2': {}, 'family': {}}, **k)


class Base(unittest.TestCase):
    def patch(self, target, name, *new, **k):
        m = mock.patch.object(target, name, *new, **k)
        self.addCleanup(m.stop)
        return m.start()

    def intel_file(self):
        """A threat-list file of this test's own; the lists in memory are put back afterwards."""
        self.addCleanup(E.intel_reload)
        p = os.path.join(_env.work_dir('deep-lists'), 'threat-lists.json')
        self.patch(E, 'INTEL_FILE', p)
        E.intel_reload()
        return p

    def sealed(self):
        self.patch(seal, 'ENABLED', True)
        self.patch(seal.time, 'sleep')
        seal.take_events()
        self.addCleanup(seal._key.clear)
        self.addCleanup(seal.take_events)


class AllowedFileInAllowedFolder(Base):
    def setUp(self):
        d = _env.work_dir('deep-allow')
        self.patch(E, 'ALLOW_FILE', os.path.join(d, 'allowed.json'))
        m = mock.patch.dict(E._allow, items=None, again=0.0)
        m.start()
        self.addCleanup(m.stop)
        self.folder = os.path.join(d, 'Tools')
        self.file = os.path.join(self.folder, 'a.exe')

    def result(self, sha=H1):
        r = dict(E.new_result(self.file), sha256=sha, known_malware=True, level='critical')
        E.apply_allow(r)
        return r['level']

    def test_the_order_does_not_matter(self):
        for order in (('folder', 'file'), ('file', 'folder')):
            E._allow_save([])
            for kind in order:
                E.allow_add(kind, self.folder if kind == 'folder' else self.file, H1 if kind == 'file' else '')
            self.assertEqual(self.result(), 'clean', order)
            self.assertEqual(self.result(H2), 'critical', 'another file under the same name')

    def test_a_folder_alone_does_not_hide_known_malware(self):
        E.allow_add('folder', self.folder)
        self.assertEqual(self.result(), 'critical')
        self.assertEqual(E.allowed_entry(self.file, H1)['kind'], 'folder')


@unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
class ListsChangedWhileEllisWasClosed(Base):
    def test_they_are_not_used_after_the_start(self):
        p = self.intel_file()
        self.sealed()
        text = json.dumps(lists(sha256={H1: '2099-01-01'}))
        seal.about_to_write(p, text)
        put(p, text)
        self.start()
        E.intel_reload()
        self.assertEqual((set(E.INTEL_HASHES), self.told), ({H1}, []))
        put(p, json.dumps(lists(sha256={H2: '2099-01-01'})))
        with mock.patch.object(seal, 'ENABLED', False):         # as while engine.py is loaded
            E.intel_reload()
        self.assertEqual(E.INTEL_HASHES, {H2})
        self.start()
        self.assertEqual(E.INTEL_HASHES, set())
        self.assertEqual(len(self.told), 1)
        self.assertIn('malware lists were changed', self.told[0])

    def test_untouched_lists_are_not_read_twice(self):
        p = self.intel_file()
        self.sealed()
        text = json.dumps(lists())
        seal.about_to_write(p, text)
        put(p, text)
        with mock.patch.object(E, 'intel_reload') as again:
            self.start()
        again.assert_not_called()

    def start(self):
        self.told = []
        core = mock.Mock(smoke=True, notice=lambda level, text: self.told.append(text))
        with mock.patch.object(P, 'blank_old_plain_keys', return_value=([], [])), mock.patch.object(E, 'allow_items'), \
                mock.patch.object(P, 'was_restored'), mock.patch.object(P.GK, 'settle'), \
                mock.patch.object(P, 'log_event'), mock.patch.object(P, 'history_add'):
            A.start_checks(core)


class BigSites(Base):
    def setUp(self):
        self.intel_file()

    def judge(self, url):
        r = E.new_result('link')
        E.judge_url(r, url, 'leads to')
        return sum(p for p, _, _ in r['reasons']), r['known_malware'], ' '.join(t for _, t, _ in r['reasons'])

    def test_one_listed_page_does_not_mark_the_whole_site(self):
        pages = ['https://steamcommunity.com/profiles/1', 'https://storage.googleapis.com/one-bucket/a.exe',
                 'https://www.youtube.com/channel/x', 'https://archive.org/download/x/a.exe']
        E._intel_apply(lists(urls=dict.fromkeys(pages, '2099-01-01'), domains={'steamcommunity.com': '2099-01-01'}))
        for page in pages:
            self.assertEqual(self.judge(page.rsplit('/', 2)[0] + '/other/page')[0], 0, page)
            points, known, why = self.judge(page)
            self.assertEqual((points >= 85, known), (True, True), page)
            self.assertIn('abuse.ch', why)

    def test_other_listed_sites_still_count(self):
        E._intel_apply(lists(urls=dict.fromkeys(['https://files.example.com/a.exe', 'https://notx.com/a',
                                                 'https://bucket.storage.googleapis.com/a.exe'], '2099-01-01')))
        for host in ('files.example.com', 'notx.com', 'bucket.storage.googleapis.com'):
            points, known, why = self.judge(f'https://{host}/b')
            self.assertEqual((points, known), (40, False), host)
            self.assertIn(host, why)
            self.assertNotIn('URLhaus', why)                    # the link may have come from ThreatFox


class Fake(io.BytesIO):
    def __init__(self, data, **headers):
        super().__init__(data)
        self.headers = {k.replace('_', '-'): v for k, v in headers.items()}


class Socket:
    def __init__(self, data):
        self.data = data

    def makefile(self, *a):
        return io.BytesIO(self.data)


class CutOff(Base):
    def fetch(self, resp):
        with mock.patch.object(E, '_open_same_host', return_value=resp):
            return E._fetch('https://example.com/list')

    def answer(self, data):
        r = http.client.HTTPResponse(Socket(data))
        r.begin()
        return r

    def test_a_download_that_ends_early_is_an_error(self):
        with self.assertRaisesRegex(ValueError, 'cut off'):
            self.fetch(self.answer(b'HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nabc'))

    def test_whole_downloads_are_not(self):
        self.assertEqual(self.fetch(self.answer(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc')), b'abc')
        self.assertEqual(self.fetch(self.answer(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')), b'')
        self.assertEqual(self.fetch(self.answer(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n'
                                                b'Content-Length: 99\r\n\r\n3\r\nabc\r\n0\r\n\r\n')), b'abc')
        self.assertEqual(self.fetch(Fake(b'abc')), b'abc')
        self.assertEqual(self.fetch(Fake(b'abc', Content_Length='odd')), b'abc')

    def test_a_page_instead_of_a_list_is_an_error(self):
        page = b'<!DOCTYPE html>\n<html><body>Down for maintenance</body></html>\n'
        for kind in ('sha256', 'urls'):
            with self.assertRaisesRegex(ValueError, 'not a threat list'):
                E._intel_rows(page, kind)
            self.assertEqual(E._intel_rows(b'', kind), set())
            self.assertEqual(E._intel_rows(b'\xef\xbb\xbf# made at 2026-12-11\n', kind), set())
            self.assertEqual(E._intel_rows(b'# made at 2026-12-11\n#\n', kind), set())

    def test_links_in_such_a_page_are_not_taken_for_listed_ones(self):
        for start in (b'', b'\n', b'\xef\xbb\xbf'):
            page = start + b'<!DOCTYPE html>\n<html xmlns="http://www.example.org/xhtml">\n<a href="https://help.example.com/">Help</a>\n'
            with self.assertRaisesRegex(ValueError, 'not a threat list'):
                E._intel_rows(page, 'urls')

    def test_a_cut_line_does_not_give_a_shorter_address(self):
        whole = b'"1","2026-12-11","https://files.example.com.br/a.exe","online"\n'
        self.assertEqual(E._intel_rows(whole + b'"2","2026-12-11","https://files.example.com', 'urls'),
                         {'https://files.example.com.br/a.exe'})
        self.assertEqual(E._intel_rows(b'https://files.example.com/a.exe\n', 'urls'), {'https://files.example.com/a.exe'})

    def test_what_came_before_the_cut_is_used(self):
        self.intel_file()
        row = '"{}","2026-12-11 08:00:00","https://files.example.com/{}.exe","online"\n'.format
        whole = (row(3, 'c') + row(2, 'b')).encode()
        for cut in (E.CutOff(whole + b'"1","2026-12-11 07:00:00","https://files.exam'), E.CutOff(whole)):
            self.patch(E, '_fetch', side_effect=lambda url, limit=0, cut=cut: self.fail_with(cut) if 'urlhaus' in url else b'')
            self.patch(E, '_threatfox', return_value=NO_TF)
            r = E.intel_update(KEY, force=True)
            self.assertTrue(r['ok'])
            self.assertEqual((r['warnings'], r['part'], r['feeds']['URLhaus']['part']), ([], ['URLhaus'], True))
            self.assertEqual(E.INTEL_URLS, {'https://files.example.com/b.exe', 'https://files.example.com/c.exe'})
            self.assertEqual(A.lists_not_updated(r), ' (only a part came: URLhaus)')
            self.assertEqual(A.lists_not_updated(dict(r, skipped=True)), ' (only a part came: URLhaus)')

    def fail_with(self, ex):
        raise ex

    def test_a_cut_list_without_one_whole_line_is_still_a_failed_one(self):
        self.intel_file()
        self.patch(E, '_threatfox', return_value=NO_TF)
        for data in (b'', b'"1","2026-12-11 07:00:00","https://files.exam', b'# made at 2026-12-11\n', b'PK\3\4\n\n'):
            self.patch(E, '_fetch', side_effect=lambda url, limit=0, data=data: self.fail_with(E.CutOff(data)) if 'urlhaus' in url else b'')
            r = E.intel_update(KEY, force=True)
            self.assertEqual((r['warnings'], r['part']), (['URLhaus: the download was cut off'], []), data)

    def test_a_cut_answer_in_pieces(self):
        with self.assertRaises(E.CutOff) as c:
            self.fetch(self.answer(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n9\r\nde'))
        self.assertEqual(c.exception.data[:3], b'abc')

    def test_when_the_list_is_full_old_and_dead_links_go_and_stay_away(self):
        self.intel_file()
        now = datetime.date.today()

        def row(i, name, days, state):
            return f'"{i}","{now - datetime.timedelta(days=days)} 08:00:00","http://{name}.example.com/","{state}","","malware"\n'
        feed = (row(5, 'z', 0, 'offline') + row(4, 'b', 1, 'offline') + row(3, 'y', 2, 'offline') + row(2, 'x', 3, 'offline')
                + row(1, 'a', 9, 'online') + row(0, 'old', 60, 'online') + row(9, 'soon', -9, 'offline')).encode()
        self.patch(E, '_fetch', side_effect=lambda url, limit=0: feed if 'urlhaus' in url else b'')
        self.patch(E, '_threatfox', return_value=NO_TF)
        self.patch(E, 'INTEL_MAX', dict(E.INTEL_MAX, urls=4))
        for _ in range(3):                                  # the same links every time, not others in turn
            self.assertTrue(E.intel_update(KEY, force=True)['ok'])
            self.assertEqual(E.INTEL_URLS, {f'http://{x}.example.com/' for x in ('a', 'z', 'b', 'soon')})

    def test_settings_shows_the_failed_list(self):
        self.intel_file()

        def fetch(url, limit=0):
            return b'"x", "' + H1.encode() + b'"\n' if 'mb-api' in url else b'<html>\n</html>'
        self.patch(E, '_fetch', side_effect=fetch)
        self.patch(E, '_threatfox', return_value=NO_TF)
        self.assertTrue(E.intel_update(KEY, force=True)['ok'])
        feeds = E.intel_status()['feeds']
        self.assertEqual((feeds['URLhaus']['ok'], bool(feeds['MalwareBazaar']['ok'])), ('', True))
        self.assertIn('not a threat list', feeds['URLhaus']['error'])


class Watched(set):
    """Notes after every change whether an entry that is in the old and the new list is there."""
    seen = ()

    def _note(name):
        def f(self, *a):
            out = getattr(set, name)(self, *a)
            self.seen += ('keep' in self,)
            return out
        return f
    clear, update, intersection_update, difference_update = map(_note, (
        'clear', 'update', 'intersection_update', 'difference_update'))




class WhileTheListsAreReloaded(Base):
    def test_what_stays_listed_is_never_missing(self):
        self.addCleanup(E.intel_reload)
        sets = {n: Watched({'keep', 'old'}) for n in ('INTEL_HASHES', 'INTEL_URLS', 'INTEL_DOMAINS', 'INTEL_C2')}
        for name, s in sets.items():
            self.patch(E, name, s)
        new = {'keep': '2099-01-01', 'new': '2099-01-01'}
        E._intel_apply(lists(sha256=new, urls=new, domains=new, c2=new))
        for name, s in sets.items():
            self.assertEqual(set(s), {'keep', 'new'}, name)
            self.assertTrue(s.seen and all(s.seen), name)

    def test_the_family_names_follow_the_new_list(self):
        self.addCleanup(E.intel_reload)
        self.patch(E, 'INTEL_FAMILY', {H1: 'Old', 'gone': 'Old'})
        E._intel_apply(lists(family={H1: 'New', H2: 'Other'}))
        self.assertEqual(E.INTEL_FAMILY, {H1: 'New', H2: 'Other'})

    def test_a_site_taken_off_the_list_at_that_moment(self):
        class Once(set):
            asked = 0

            def __contains__(self, x):
                self.asked += x == 'bad.example'
                return x == 'bad.example' and self.asked == 1
        self.patch(E, 'INTEL_DOMAINS', Once())
        r = E.new_result('link')
        E.judge_url(r, 'https://cdn.bad.example/a')
        self.assertIn('bad.example', r['reasons'][0][1])


class ListThatCannotBeSaved(Base):
    def test_it_is_used_and_not_downloaded_again_at_once(self):
        p = self.intel_file()
        rows = b'"x", "' + H1.encode() + b'"\n'
        self.patch(E, '_fetch', side_effect=lambda url, limit=0: rows if 'mb-api' in url else b'')
        self.patch(E, '_threatfox', return_value=NO_TF)
        real = os.replace

        def refuse(a, b):
            if b == p:
                raise PermissionError(13, 'in use')
            return real(a, b)
        with mock.patch.object(os, 'replace', refuse):
            r = E.intel_update(KEY)
        self.assertFalse(r['ok'])
        self.assertIn('could not be saved', r['error'])
        self.assertIn(H1, E.INTEL_HASHES)
        self.assertLess(A.seconds_since(E.intel_status()['checked']), 3600)      # what the automatic update goes by
        self.assertEqual(os.listdir(os.path.dirname(p)), [])
        self.assertTrue(E.intel_update(KEY)['ok'])                               # and it can be saved again later
        self.assertTrue(os.path.isfile(p))


class OwnList(Base):
    def setUp(self):
        self.d = _env.work_dir('deep-own')
        self.patch(E, 'APP_DIR', self.d)
        m = mock.patch.dict(E._iocs_note, told=None, new=None)
        m.start()
        self.addCleanup(m.stop)
        m = mock.patch.dict(E.IOCS)
        m.start()
        self.addCleanup(m.stop)
        self.p = os.path.join(self.d, 'iocs.json')
        self.good = json.dumps(dict(E.DEFAULT_IOCS, sha256=[H1]))

    def busy(self):
        """Another program has iocs.json open. (Without the repeated tries, to be quick.)"""
        real, read = open, seal.read_own

        def refused(p, *a, **k):
            if p == self.p:
                raise PermissionError(13, 'in use')
            return real(p, *a, **k)
        self.patch(seal, 'read_own', lambda path, wait=0: read(path, 0))
        return mock.patch('builtins.open', refused)

    def test_saved_by_notepad_or_powershell(self):
        put(self.p, self.good.encode('utf-8-sig'))
        self.assertEqual(E.load_iocs()['sha256'], {H1})
        self.assertEqual(E.iocs_note(), '')

    def test_busy_during_a_threat_scan(self):
        put(self.p, self.good)
        A.reload_iocs()
        with self.busy():
            A.reload_iocs()
        self.assertEqual(E.IOCS['sha256'], {H1})
        self.assertEqual(E.iocs_note(), '')

    def test_busy_at_the_start(self):
        put(self.p, self.good)
        with self.busy():
            self.assertEqual(E.load_iocs()['names'], set(E.DEFAULT_IOCS['names']))
        self.assertIn('could not read it', E.iocs_note())

    def test_a_mistake_is_told_once_and_keeps_what_was_loaded(self):
        put(self.p, self.good)
        A.reload_iocs()
        put(self.p, self.good.replace('"sha256": [', '"sha256": [,'))
        with open(self.p, 'rb') as f:
            before = f.read()
        core = mock.Mock()
        core.window_visible.return_value = False
        self.patch(P, 'log_event')
        self.patch(P, 'history_add')
        toast = self.patch(P, 'toast')
        for _ in range(3):
            A.reload_iocs()
            A.tell_outside_changes(core)
        self.assertEqual(E.IOCS['sha256'], {H1})
        self.assertEqual((core.notice.call_count, toast.call_count), (1, 1))
        self.assertIn('iocs.json', core.notice.call_args[0][1])
        self.assertNotIn('changed', toast.call_args[0][0])
        with open(self.p, 'rb') as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(E.load_iocs()['names'], set(E.DEFAULT_IOCS['names']), 'at a start: the built-in list')

    def test_a_mistake_in_one_kind_keeps_what_was_loaded_of_it(self):
        put(self.p, self.good)
        A.reload_iocs()
        put(self.p, json.dumps(dict(E.DEFAULT_IOCS, sha256=H1, md5=['c' * 32])))        # no [ ] around the first
        A.reload_iocs()
        self.assertEqual((E.IOCS['sha256'], E.IOCS['md5']), ({H1}, {'c' * 32}))
        self.assertIn('mistake', E.iocs_note())

    def test_other_ways_to_spoil_it(self):
        for data in (self.good.encode('utf-16'), b'[]', b'', json.dumps({'names': 'a.exe'}).encode()):
            E._iocs_note.update(told=None, new=None)
            put(self.p, data)
            self.assertEqual(E.load_iocs()['names'], set(E.DEFAULT_IOCS['names']))
            self.assertIn('mistake', E.iocs_note())

    def test_the_command_line_scanner_says_it_too(self):
        put(self.p, '{')
        E.load_iocs()
        said = []
        self.patch(ellis_scan, 'ask_agreement', return_value=True)
        self.patch(ellis_scan, 'err', side_effect=lambda t='': said.append(t))
        self.patch(ellis_scan, 'out')
        ellis_scan.main([put(os.path.join(self.d, 'a.txt'), 'hello')])
        self.assertIn('iocs.json', said[0])


class OnTheDisk(Base):
    """A power cut right after a list is swapped in must not leave an empty one: the contents are flushed first."""

    def setUp(self):
        self.d = _env.work_dir('deep-sync')
        self.steps = []
        sync, swap = os.fsync, os.replace
        self.patch(os, 'fsync', lambda fd: (self.steps.append('sync'), sync(fd))[1])
        self.patch(os, 'replace', lambda a, b: (self.steps.append(os.path.basename(b)), swap(a, b))[1])

    def check(self, *names):
        for n in names:
            self.assertIn(n, self.steps)
        for i, s in enumerate(self.steps):
            if s != 'sync':
                self.assertIn('sync', self.steps[:i], s)
                self.assertGreater(self.steps[:i + 1].count('sync'), sum(x != 'sync' for x in self.steps[:i]), s)

    def test_the_streak(self):
        with mock.patch.object(streak, 'newest_event_id', return_value=0):
            streak.Ledger(self.d).save()
        self.check('streak.json')

    @unittest.skipUnless(os.name == 'nt', 'the seal uses Windows DPAPI')
    def test_the_lists_and_their_seals(self):
        self.sealed()
        put(os.path.join(self.d, 'settings.json'), '{}')
        self.patch(E, 'ALLOW_FILE', os.path.join(self.d, 'allowed.json'))
        with mock.patch.dict(E._allow, items=[], again=0.0):
            E.allow_add('folder', os.path.join(self.d, 'x'))
        self.intel_file()
        self.patch(E, '_fetch', return_value=b'')
        self.patch(E, '_threatfox', return_value=NO_TF)
        self.assertTrue(E.intel_update(KEY, force=True)['ok'])
        self.check(seal.KEY_NAME, 'settings.json.seal', 'allowed.json.seal', 'allowed.json', 'threat-lists.json.seal',
                   'threat-lists.json')
        self.assertEqual((seal.check(E.ALLOW_FILE), seal.check(E.INTEL_FILE)), (seal.OK, seal.OK))


if __name__ == '__main__':
    unittest.main()
