# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""URLhaus failed with "certificate verify failed: unable to get local issuer certificate" on a PC that had never met
its certificate authority: Windows fetches such roots on demand, Python only sees the ones already there, and Ellis
read the store once at start. Ellis now asks Windows to fetch the root and tries once more, with the check still on."""
import ssl
import unittest
import urllib.error
import urllib.request
from unittest import mock

from tests import _env  # noqa: F401
import engine as E


def cert_error(code=20):
    e = ssl.SSLCertVerificationError(1, 'certificate verify failed: unable to get local issuer certificate')
    e.verify_code = code
    return urllib.error.URLError(e)


class Opener:
    def __init__(self, results):
        self.results, self.calls = results, 0

    def open(self, req, timeout=0):
        self.calls += 1
        r = self.results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


class MissingRoot(unittest.TestCase):
    REQ = urllib.request.Request('https://lists.example/v2/files/exports/KEY/recent.csv')

    def go(self, first, second, fetch=None):
        made = [Opener([first]), Opener([second])]
        openers = list(made)
        asked = []
        with mock.patch.object(E, '_opener', lambda same: openers.pop(0)), \
                mock.patch.object(E, '_windows_fetch_roots', fetch or (lambda h, p=443: asked.append((h, p)) or True)):
            open_ = E._open_checked(True)
            try:
                return open_(self.REQ, timeout=5), asked, made
            except OSError as e:
                return e, asked, made

    def test_windows_is_asked_and_the_request_is_made_again(self):
        got, asked, made = self.go(cert_error(), 'the list')
        self.assertEqual(got, 'the list')
        self.assertEqual(asked, [('lists.example', 443)])
        self.assertEqual([o.calls for o in made], [1, 1])          # the second try used a newly built opener

    def test_if_the_check_fails_again_the_error_stays(self):
        first = cert_error()
        got, asked, made = self.go(first, cert_error())
        self.assertIs(got, first)

    def test_other_failures_do_not_ask_windows(self):
        for err in (urllib.error.URLError(OSError('no route')), cert_error(10), cert_error(62),
                    urllib.error.URLError(ssl.SSLError(1, 'wrong version number'))):
            got, asked, made = self.go(err, 'never')
            self.assertIs(got, err)
            self.assertEqual(asked, [])
            self.assertEqual(made[1].calls, 0)

    def test_a_failure_while_asking_windows_gives_the_first_error(self):
        first = cert_error()

        def boom(h, p=443):
            raise OSError('could not connect')
        got, asked, made = self.go(first, 'never', fetch=boom)
        self.assertIs(got, first)

    def test_every_opener_still_checks_certificates_and_names(self):
        for same in (True, False):
            ctx = [h for h in E._opener(same).handlers if isinstance(h, urllib.request.HTTPSHandler)][0]._context
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)

    def test_what_counts_as_a_missing_root(self):
        self.assertTrue(E._missing_root(cert_error(20)))
        self.assertTrue(E._missing_root(cert_error(19)))
        self.assertFalse(E._missing_root(cert_error(10)))           # expired
        self.assertFalse(E._missing_root(cert_error(62)))           # wrong host name
        self.assertFalse(E._missing_root(OSError('x')))


if __name__ == '__main__':
    unittest.main()
