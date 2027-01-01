# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""Ellis as people really use it: a bad connection, large text, closing too early, double clicks, going back, long names,
and names that are written to be misread. The window's part is native/tests/unit/RoughWindow.cs."""
import hashlib
import http.client
import io
import os
import unittest
import urllib.error
from unittest import mock

from tests import _env
from tests.test_native_window import dotnet
from tests.test_native_window_hands import HandsWindow as Hands

import app
import engine as E
import protect as P
import updater as U

TURN = chr(0x202e)


class Answer(io.BytesIO):
    """An answer of a server that says it sends `says` bytes and may break off."""
    def __init__(self, data, says=None, status=200, breaks=None):
        super().__init__(data)
        self.headers = {'Content-Length': str(len(data) if says is None else says)}
        self.status, self.breaks = status, breaks

    def read1(self, n=-1):
        b = super().read1(min(n, 1000) if n > 0 else 1000)
        if not b and self.breaks:
            raise self.breaks
        return b


class BadConnection(unittest.TestCase):
    DATA = b'MZ' + bytes(range(256)) * 40

    def download(self, answers, waits=(0, 0, 0), **kw):
        asked = []
        left = list(answers)

        def fake(url, accept, timeout=30, start=0):
            asked.append(start)
            a = left.pop(0)
            if isinstance(a, Exception):
                raise a
            return a
        root = _env.work_dir('rough-updates')
        sums = f'{hashlib.sha256(self.DATA).hexdigest()}  Ellis-Setup-9.9.9.exe\n'.encode()
        info = {'setup': {'name': 'Ellis-Setup-9.9.9.exe', 'url': 'u', 'sums': 's'}}
        try:
            with mock.patch.object(U, '_get', return_value=sums), mock.patch.object(U, '_open', fake), \
                    mock.patch.object(U, 'WAITS', waits):
                with open(U.download(info, root, **kw), 'rb') as f:
                    return f.read(), asked
        except U.UpdateError as e:
            self.assertEqual(os.listdir(root), [])
            return str(e), asked

    def test_a_download_goes_on_where_it_broke_off(self):
        n = len(self.DATA)
        got, asked = self.download([Answer(self.DATA[:3000], n, breaks=ConnectionResetError()),
                                    Answer(self.DATA[3000:7000], n - 3000, 206), OSError('no route'),
                                    Answer(self.DATA[7000:], status=206)])
        self.assertEqual(got, self.DATA)
        self.assertEqual(asked, [0, 3000, 7000, 7000])

    def test_a_server_that_sends_all_of_it_again(self):
        got, asked = self.download([Answer(self.DATA[:3000], len(self.DATA)), Answer(self.DATA)])
        self.assertEqual((got, asked), (self.DATA, [0, 3000]))

    def test_it_gives_up_after_a_few_times(self):
        got, asked = self.download([Answer(self.DATA[:3000], 9000)] + [Answer(b'', 6000, 206) for _ in range(9)])
        self.assertEqual((got, len(asked)), (U.CUT_SHORT, 4))

    def test_no_connection_at_all_is_told_at_once(self):
        got, asked = self.download([OSError('offline')])
        self.assertIn('connection', got)
        self.assertEqual(asked, [0])

    def test_an_answer_of_the_server_is_not_asked_for_again(self):
        got, asked = self.download([urllib.error.HTTPError('u', 404, 'gone', {}, None)])
        self.assertEqual(len(asked), 1)

    def test_it_can_be_cancelled_while_it_waits(self):
        n = [0]

        def cancel():
            n[0] += 1
            return n[0] > 5
        got, asked = self.download([Answer(self.DATA[:3000], 9000)], waits=(60,), cancel=cancel)
        self.assertEqual(asked, [0])
        self.assertIn('cancelled', got)

    def test_a_connection_that_only_drips_is_given_up(self):
        now = [0]

        def clock():
            now[0] += 50                        # each byte takes 50 seconds: the connection's own limit never strikes
            return now[0]

        class Drip:
            def read1(self, n):
                return b'x'
        with self.assertRaises(TimeoutError):
            E.read_steady(Drip(), 10 ** 6, clock)
        self.assertLess(now[0], 400)

    def test_a_slow_but_steady_one_is_not(self):
        now = [0]

        def clock():
            now[0] += 10
            return now[0]
        data = bytes(600_000)

        class Slow(io.BytesIO):
            def read1(self, n=-1):
                return super().read1(min(n, 20_000))
        self.assertEqual(E.read_steady(Slow(data), 10 ** 6, clock), data)
        self.assertEqual(E.read_steady(Slow(data), 1234, clock), data[:1234])

    def test_what_did_arrive_is_not_lost(self):
        class Cut(io.BytesIO):
            def read1(self, n=-1):
                b = super().read1(4)
                if not b:
                    raise http.client.IncompleteRead(b'!')
                return b
        with self.assertRaises(http.client.IncompleteRead) as cm:
            E.read_steady(Cut(b'first lines'), 100)
        self.assertEqual(cm.exception.partial, b'first lines!')


class NamesToBeMisread(unittest.TestCase):
    NAME, SHOWN = 'invoice' + TURN + 'fdp.exe', 'invoice[U+202E]fdp.exe'

    def test_other_names_stay_as_they_are(self):
        for s in ('a.exe', '\u05d7\u05e9\u05d1\u05d5\u05df.pdf', '<b>&amp;</b>', 'x' * 400, ''):
            self.assertEqual(P.visible(s), s)

    def test_in_a_notification(self):
        seen = []
        with mock.patch.object(P, 'quiet_now', return_value=False), \
                mock.patch.object(P.subprocess, 'Popen', lambda a, env=None, **k: seen.append((env['G_T'], env['G_M']))), \
                mock.patch.object(P.V, 'OWN_CHILDREN', set()):
            P.toast(self.NAME, 'Blocked ' + self.NAME, urgent=True)
        self.assertEqual(seen, [(self.SHOWN, 'Blocked ' + self.SHOWN)])

    def test_in_the_question_about_a_paused_program(self):
        head, body = app.gate_text({'name': self.NAME, 'path': 'C:\\x\\' + self.NAME, 'reasons': ['Two endings'], 'verdict': 'High'})
        self.assertIn(self.SHOWN, head)
        self.assertIn(self.SHOWN, body)
        self.assertNotIn(TURN, head + body)

    def test_in_a_question_of_windows(self):
        seen = []
        box = mock.Mock(side_effect=lambda w, text, title, f: seen.append((title, text)) or 6)
        with mock.patch.object(app.ctypes, 'windll', mock.Mock(user32=mock.Mock(MessageBoxW=box))):
            self.assertTrue(app.native_confirm('Allow?', self.NAME))
        self.assertEqual(seen, [('Allow?', self.SHOWN)])


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class TheWindow(unittest.TestCase):
    run_parts = Hands.run_parts

    def test_used_roughly(self):
        self.run_parts('rough')


del Hands

if __name__ == '__main__':
    unittest.main()
