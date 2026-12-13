# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Defender's scan tool exits with code 2 both when it finds a threat and when the scan fails. Ellis read every
code 2 as a detection: on 2026-12-14 a harmless program that was deleted seconds after it started was reported as
"Listed as known malware (100/100)" with the reason "(unnamed threat)", and real-time protection tried to quarantine
it. Only output that names or counts a threat is a detection. The outputs below are Defender's own wording."""
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E

GONE = ('[Failed][0x80070002] The system cannot find the file specified.\n'
        'CmdTool: Failed with hr = 0x80070002. Check MpCmdRun.log for more information\n')
CLEAN = 'Scan starting...\nScan finished.\nScanning C:\\x\\a.exe found no threats.\n'
FOUND = ('Scan starting...\nScan finished.\nScanning C:\\x\\a.exe found 1 threats.\n\n'
         '<===========================LIST OF DETECTED THREATS==========================>\n'
         '----------------------------- Threat information ------------------------------\n'
         'Threat                  : Virus:DOS/EICAR_Test_File\nResources               : 1 total\n')


class DefenderAnswer(unittest.TestCase):
    def test_a_failed_scan_is_an_error_not_a_threat(self):
        status, why = E.defender_answer(2, GONE)
        self.assertEqual(status, 'error')
        self.assertIn('cannot find the file', why[0])
        self.assertEqual(E.defender_answer(2, '')[0], 'error')

    def test_a_named_threat_is_a_threat(self):
        self.assertEqual(E.defender_answer(2, FOUND), ('threat', ['Virus:DOS/EICAR_Test_File']))

    def test_a_counted_threat_without_a_name_is_still_a_threat(self):
        self.assertEqual(E.defender_answer(2, 'Scanning C:\\x\\a.exe found 2 threats.\n'), ('threat', ['(unnamed threat)']))

    def test_clean_and_other_codes(self):
        self.assertEqual(E.defender_answer(0, CLEAN), ('clean', []))
        self.assertEqual(E.defender_answer(2, CLEAN)[0], 'error')       # code 2 with "found no threats": not a detection
        self.assertEqual(E.defender_answer(1, 'something else')[0], 'error')

    def test_the_scan_passes_the_tools_answer_through(self):
        done = mock.Mock(returncode=2, stdout=GONE, stderr='')
        with mock.patch.object(E, 'find_mpcmdrun', return_value='MpCmdRun.exe'), \
                mock.patch.object(E.subprocess, 'run', return_value=done):
            self.assertEqual(E.defender_scan('C:\\x\\gone.exe')[0], 'error')


if __name__ == '__main__':
    unittest.main()
