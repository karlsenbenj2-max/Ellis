# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Listed sites and servers in every spelling and on shared platforms, and online look-ups that nobody answered.
Nothing goes online here: the lists hold made-up entries, and every answer from outside is fixed text."""
import os
import subprocess
import time
import unittest
from unittest import mock

from tests import _env
from tests.test_deep_links_lookups import WithLists, texts
import engine as E
import protect as P

IP = '192.0.2.7'
SPELLINGS = ('3221225991', '0xc0000207', '0XC0.0.2.7', '0300.0.2.7', '192.0.519', '192.519', '0xc0.0x0.0x2.0x7', '192.0.2.7.',
             '%3192.0.2.7', '\uff11\uff19\uff12.0.2.7')


class BothLists(WithLists):
    def test_a_listed_link_does_not_make_a_listed_site_look_better(self):
        for site in ('bad.example', 'a.bad.example'):
            self.lists(urls=[f'https://{site}/gate'], domains=['bad.example'])
            r = E.check_link(f'https://{site}/x')
            self.assertEqual((r['level'], r['score']), ('high', 60), site)
            self.assertIn('ThreatFox', texts(r))
            self.assertTrue(E.check_link(f'https://{site}/gate')['known_bad'], 'the listed link itself')

    def test_a_site_with_only_a_listed_link_stays_as_it_was(self):
        self.lists(urls=['https://bad.example/gate'])
        self.assertEqual(E.check_link('https://bad.example/x')['score'], 40)
        self.assertEqual(E.check_link('https://a.bad.example/x')['score'], 0)


class AddressSpellings(WithLists):
    def test_a_listed_server_is_found_in_every_spelling(self):
        self.lists(c2={IP + ':8080': 'AsyncRAT'})
        for name in SPELLINGS:
            r = E.check_link(f'http://{name}:8080/i')
            self.assertEqual((r['ok'], r.get('host')), (True, IP), name)
            self.assertIn('AsyncRAT', texts(r), name)
            self.assertIn('bare IP address', texts(r), name)
            self.assertNotIn('ThreatFox', texts(E.check_link(f'http://{name}:8081/i')), name)

    def test_a_listed_link_is_found_in_every_spelling(self):
        self.lists(urls=[f'http://{IP}:8080/i'])
        for name in SPELLINGS:
            self.assertTrue(E.check_link(f'http://{name}:8080/i')['known_bad'], name)
            r = E.new_result('a.bin')
            E.judge_url(r, f'http://{name}:8080/i')
            self.assertTrue(r['known_malware'], name)

    def test_an_entry_in_an_odd_spelling_still_counts(self):
        self.lists(urls=['http://3221225991/i'])
        for link in ('http://3221225991/i', 'http://3221225991:80/i', 'https://3221225991/i#x'):
            self.assertTrue(E.check_link(link)['known_bad'], link)
        self.assertIn('abuse.ch', texts(E.check_link(f'http://{IP}/i')))

    def test_names_that_are_no_address_stay_as_they_are(self):
        for name in ('256.0.2.7', '192.0.2.256', '1.2.3.4.5', '4294967296', '0400.0.0.1', '192.0.08.1', '192..2.7', '1.2.3.0xg', 'a.7',
                     '0xc0.example', '3221225991.example', 'dead.beef', '::ffff:192.0.2.7', '9' * 900, '', '.', '..'):
            self.assertEqual(E.site_name(name), name.removesuffix('.'), name[:40])

    def test_an_address_at_home_is_still_one(self):
        for name in ('0x7f.1', '2130706433', '0300.0250.1.1', '10.1'):
            r = E.new_result('photo.jpg')
            E.judge_url(r, f'http://{name}/photo.jpg', exec_like=False)
            self.assertEqual(r['reasons'], [], name)


class SharedPlatforms(WithLists):
    OWN = ('d1abc.cloudfront.net', 'evilbucket.s3.amazonaws.com', 'my.bucket.s3.eu-west-1.amazonaws.com',
           'bucket.s3-us-west-2.amazonaws.com', 'bucket.s3.dualstack.eu-west-1.amazonaws.com',
           'bucket.s3-website-us-east-1.amazonaws.com', 'ec2-192-0-2-7.compute-1.amazonaws.com',
           'ec2-192-0-2-7.eu-west-1.compute.amazonaws.com', 'a1b2c3.execute-api.eu-west-1.amazonaws.com',
           'lb-1.eu-west-1.elb.amazonaws.com', 'lb-1.elb.eu-west-1.amazonaws.com')
    SHARED = ('cloudfront.net', 'amazonaws.com', 's3.amazonaws.com', 's3.eu-west-1.amazonaws.com', 's3-us-west-2.amazonaws.com',
              's3.dualstack.eu-west-1.amazonaws.com', 's3-accelerate.amazonaws.com', 'sqs.eu-west-1.amazonaws.com',
              'execute-api.eu-west-1.amazonaws.com', 'eu-west-1.elb.amazonaws.com', 'eu-west-1.compute.amazonaws.com',
              'cdn.discordapp.com', 'raw.githubusercontent.com', 'drive.google.com', 'storage.googleapis.com')

    def test_one_customers_own_name_counts_when_it_is_listed_itself(self):
        self.lists(domains=self.OWN)
        for name in self.OWN:
            r = E.check_link(f'https://{name}/x')
            self.assertEqual(r['level'], 'high', name)
            self.assertIn(f'ThreatFox lists as used by malware ({name}', texts(r))
        for name in ('d2xyz.cloudfront.net', 'other.s3.amazonaws.com', 's3.amazonaws.com', 'ec2-192-0-2-8.compute-1.amazonaws.com'):
            self.assertNotIn('ThreatFox', texts(E.check_link(f'https://{name}/x')), name)

    def test_a_name_that_everybody_shares_never_does(self):
        self.lists(domains=self.SHARED)
        self.assertEqual(E.INTEL_DOMAINS, set())

    def test_one_listed_page_still_says_nothing_about_the_site(self):
        self.lists(urls=[f'https://{x}/a.bin' for x in self.OWN + self.SHARED])
        self.assertEqual(E.INTEL_HOSTS, set())


    def test_long_names_take_no_time(self):
        n, t = 200000, time.perf_counter()
        for s in ('a', '.', '.s3', '.s3.a', 's3-', '-', '1', ' ', '[', '\n', '.elb', 'ec2-1.', '0x'):
            for name in (s * (n // len(s)), 'd' + s * (n // len(s)) + '.amazonaws.com', s * (n // len(s)) + '.amazonaws.comx'):
                E._ONE_CUSTOMER.fullmatch(name)
                E._dotted(s * (1000 // len(s)))                     # site_name gives it nothing longer
        self.assertLess(time.perf_counter() - t, 5)


class NobodyAnswered(unittest.TestCase):
    """Online look-ups without keys: CIRCL, and Team Cymru by way of nslookup."""
    def setUp(self):
        self.path = os.path.join(_env.work_dir('listed-links'), 'a.ps1')
        with open(self.path, 'w') as f:
            f.write(f'Write-Host "harmless {self.id()}"\n')
        self.settings = dict(P.DEFAULTS, defender=False, prevalence=False, online=True)

    def scan(self, circl, dns):
        """(result, how often CIRCL was asked)"""
        with mock.patch.object(E, 'http_json', return_value=circl) as asked, \
                mock.patch.object(E, 'check_signatures', return_value={}), \
                mock.patch.object(E.subprocess, 'run', side_effect=dns if isinstance(dns, Exception) else None,
                                  return_value=mock.Mock(stdout=dns, returncode=0)):
            r = list(E.scan_files([self.path], self.settings))[0]
        return r, asked.call_count

    def test_a_file_is_asked_about_again_when_circl_was_out_of_reach(self):
        for _ in range(2):
            r, n = self.scan((0, None), '')
            self.assertEqual((r['level'], r.get('not_asked'), n), ('low', True, 1))
            self.assertEqual(r['details']['CIRCL hashlookup'], 'could not be reached')
            self.assertNotIn('Team Cymru', r['details'])
        r, n = self.scan((404, None), '"1700000000 62"')
        self.assertEqual((n, r['level']), (1, 'high'), 'the answer counts as soon as there is one')

    def test_a_file_is_asked_about_again_when_team_cymru_was_out_of_reach(self):
        for why in (subprocess.TimeoutExpired('nslookup', 10), OSError('could not start')):
            r, n = self.scan((404, None), why)
            self.assertEqual((r.get('not_asked'), n), (True, 1))
            self.assertEqual(r['details']['Team Cymru'], 'could not be reached')

    def test_a_file_that_nobody_knows_is_remembered(self):
        r, n = self.scan((404, None), '')
        self.assertEqual((r['level'], r.get('not_asked'), n), ('low', None, 1))
        self.assertNotIn('CIRCL hashlookup', r['details'])
        self.assertEqual(self.scan((404, None), '')[1], 0)


if __name__ == '__main__':
    unittest.main()
