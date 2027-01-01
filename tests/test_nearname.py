# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Names made to be taken for a program of Windows (nearname.py). Only names, no files."""
import unittest

from tests import _env  # noqa: F401
import engine as E
import nearname as N


class NearNames(unittest.TestCase):
    def test_taken_for_windows(self):
        for name, real in {'svch0st.exe': 'svchost', 'scvhost.exe': 'svchost', 'svchosts.exe': 'svchost', 'svhost.exe': 'svchost', 'lsasss.exe': 'lsass', '1sass.exe': 'lsass',
                           'lsas.exe': 'lsass', 'cssrs.exe': 'csrss', 'expl0rer.exe': 'explorer', 'exp1orer.exe': 'explorer', 'explorer .exe': 'explorer', 'rundl132.exe': 'rundll32',
                           'RuntimeBr0ker.exe': 'runtimebroker', 'w1ninit.exe': 'wininit', 'winlogin.exe': 'winlogon', 'taskmqr.exe': 'taskmgr', 'power5hell.scr': 'powershell',
                           '\u0435xplorer.exe': 'explorer', 'sv\u0441host.exe': 'svchost', 'c\uff54fmon.exe': 'ctfmon', 'MsMpEnq.exe': 'msmpeng'}.items():
            with self.subTest(ascii(name)):
                self.assertEqual(N.taken_for('C:\\a\\' + name), real + '.exe')

    def test_names_that_look_the_same(self):
        for name in ('Isass.exe', 'rundII32.exe', 'dIIhost.exe', 'srnss.exe', 'ctfrnon.exe', 'vvinlogon.exe', 'lsass\u200b.exe', 'lsass .exe', 'svch0st.exe.'):
            with self.subTest(ascii(name)):
                self.assertTrue(N.taken_for(name))

    def test_programs_of_others(self):
        for name in ('Ssms.exe', 'iExplorer.exe', 'Service1.exe', 'service5.exe', 'ServiceX.exe', 'eServices.exe', 'WinUnit.exe', 'QExplorer.exe', 'AudioDB.exe', 'wininst.exe',
                     'explore2.exe', 'taskhost1.exe', 'Xplorer.exe'):
            with self.subTest(name):
                self.assertEqual(N.taken_for(name), '')

    def test_honest_names(self):
        for name in ('svchost.exe', 'explorer.exe', 'service.exe', 'explore.exe', 'notepad2.exe', 'notepads.exe', 'notepad++.exe', 'cscript.exe', 'wscript.exe', 'chromium.exe',
                     'chrome2.exe', 'powershell7.exe', 'powershell_ise.exe', 'glass.exe', 'lasso.exe', 'class.exe', 'smsc.exe', 'sms.exe', 'host.exe', 'ghost.exe', 'explorer2.exe',
                     'iexplore.exe', 'svchost.dll', 'svch0st.txt', 'taskmanager.exe', 'dwm.exe', 'cmd.exe', 'cmder.exe', 'setup.exe', 'a.exe', '.exe', ''):
            with self.subTest(name):
                self.assertEqual(N.taken_for(name), '')

    def test_points(self):
        for prefix in ('', 'inside archive: '):
            r = E.new_result('')
            E.name_checks(r, 'x/svch0st.exe', prefix)
            self.assertEqual([x[0] for x in r['reasons']], [30])
            self.assertIn('svchost.exe', r['reasons'][0][1])


if __name__ == '__main__':
    unittest.main()
