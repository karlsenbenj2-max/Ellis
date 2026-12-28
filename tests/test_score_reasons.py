# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Home says what lowers the security score, and a finding has a button to the page where it is put right. The window's half of
it is in native/tests/unit/MoreWindow.cs."""
import os
import unittest
from unittest import mock

import syscheck as S
import tools as T
from tests import test_deep_system_check as DS

WEAK = dict(RealTimeProtectionEnabled=False, IsTamperProtected=False, BehaviorMonitorEnabled=False, AntivirusSignatureAge=9,
            PUAProtection=0, MAPSReporting=0, CloudBlockLevel=0, EnableNetworkProtection=0, EnableControlledFolderAccess=0,
            AsrIds=[None], AsrActions=[None], Firewall=['Domain=True', 'Public=False'], LastHotfix='2020-01-01',
            ExclusionPath=[r'D:\Games'])


@unittest.skipUnless(os.name == 'nt', 'reads the settings of Windows')
class ScoreReasons(unittest.TestCase):
    def posture(self, **change):
        return DS.SecuritySettings().posture(**change)

    def test_the_points_add_up_to_the_score(self):
        for change in ({}, WEAK, dict(AsrIds='missing', AsrActions='missing', PUAProtection=None),
                       dict(AMRunningMode='Passive Mode', AV=['Windows Defender=60100', 'Other AV=61000'])):
            with self.subTest(sorted(change)):
                score, _, out = self.posture(**change)
                lost = S.lowers(out)
                self.assertTrue(all(x['points'] >= 1 for x in lost))
                self.assertLessEqual(abs(100 - score - sum(x['points'] for x in lost)), max(1, len(lost) / 2))     # each is rounded

    def test_the_most_first_and_only_what_costs_points(self):
        _, _, out = self.posture(**WEAK)
        lost = S.lowers(out)
        points = [x['points'] for x in lost]
        self.assertEqual(points, sorted(points, reverse=True))
        self.assertEqual(lost[0]['title'], 'Defender real-time protection is OFF')
        self.assertFalse([x for x in lost if x['level'] == 'ok'])
        self.assertFalse([x for x in lost if 'exclusion' in x['title']])                # told, but not rated

    def test_everything_that_costs_points_says_what_to_do(self):
        _, _, out = self.posture(**WEAK)
        self.assertEqual([x['title'] for x in S.lowers(out) if not x['fix']], [])

    def test_the_right_page(self):
        _, _, out = self.posture(**WEAK)
        pages = {f['title']: S.page_for(f) for f in out}
        for title, page in {'Defender real-time protection is OFF': 'threatsettings', 'Tamper protection is OFF': 'threatsettings',
                            'Defender definitions are 9 days old': 'threat', 'Defender behaviour monitoring is off': 'harden',
                            'Firewall is OFF for: Public': 'firewall',
                            'Ransomware protection (controlled folder access) is off': 'ransomware',
                            'Defender has 1 exclusion(s) - places it never scans': 'exclusions'}.items():
            self.assertEqual(pages.get(title), page, title)
        self.assertEqual(S.page_for(S.finding('a', 'ok', 'fine', fix='Harden Windows page')), '')
        self.assertEqual(S.page_for(S.finding('a', 'high', 'x', fix='Remove it.')), '')

    def test_every_page_can_be_opened(self):
        for _, page in S.PAGES:
            if page == 'harden':
                continue
            with self.subTest(page), mock.patch.object(T.os, 'startfile', create=True) as start:
                self.assertTrue(T.Tools.open_settings(page)['ok'])
                start.assert_called_once_with(T.SETTINGS_PAGES[page])
        self.assertTrue(os.path.isfile(T.SETTINGS_PAGES['uac']))
        for page, uri in T.SETTINGS_PAGES.items():
            self.assertTrue(uri.startswith(('ms-settings:', 'windowsdefender://')) or page == 'uac', uri)

    def test_nothing_else_can_be_opened(self):
        with mock.patch.object(T.os, 'startfile', create=True) as start:
            for bad in ('windowsdefender://x', 'C:\\Windows\\System32\\cmd.exe', '', None, 3, ['uac']):
                self.assertFalse(T.Tools.open_settings(bad)['ok'], bad)
            start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
