# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The System check on what uninstalled programs leave behind, and on the drivers that hardware tools unpack: no reason to worry.
Nothing on this PC is read or changed."""
import os
import unittest
from unittest import mock

from tests import _env
import engine as E
import syscheck as S

MICROSOFT = 'Microsoft Windows Hardware Compatibility Publisher'


def result(**change):
    return {**E.new_result('x.sys'), 'original_name': 'cpuz.sys', 'signed_valid': True, 'signer': MICROSOFT, 'level': 'low', **change}


class Leftovers(unittest.TestCase):
    def level(self, where, path):
        with mock.patch.object(S, 'autostart_entries', return_value={'t': (where, 'Fixture', f'"{path}"' if where != 'Driver' else path)}), \
                mock.patch.object(S, 'audit_wmi_and_misc', return_value=[]), mock.patch.object(E, 'user_writable', return_value=True):
            return [f['level'] for f in S.audit_persistence() if 'no longer exists' in f['title']]

    def test_an_uninstalled_program(self):
        d = _env.work_dir('leftovers')
        self.assertEqual(self.level('HKCU Run', os.path.join(d, 'Program', 'program.exe')), ['low'])
        self.assertEqual(self.level('Driver', os.path.join(d, 'tool.sys')), ['low'])

    def test_only_the_file_is_gone(self):
        os.makedirs(os.path.join(_env.work_dir('leftovers'), 'Program'), exist_ok=True)
        self.assertEqual(self.level('HKCU Run', os.path.join(_env.work_dir('leftovers'), 'program.exe')), ['medium'])


class ToolDrivers(unittest.TestCase):
    PATH = r'C:\ProgramData\CPUID Software\SDK\a1B2c3D4'

    def test_checked_by_microsoft(self):
        self.assertTrue(S.tool_driver(result()))
        self.assertEqual(S.new_driver(result(), self.PATH), ('low', ''))

    def test_every_other_one_is_still_named(self):
        for change in ({'signed_valid': False}, {'signer': 'CPUID'}, {'original_name': 'cpuz141.sys'}, {'original_name': 'other.sys'}, {'original_name': 'my-cpuz.sys'},
                       {'level': 'medium'}, {'signer': ''}):
            self.assertFalse(S.tool_driver(result(**change)), change)
            self.assertNotEqual(S.new_driver(result(**change), self.PATH)[0], 'low', change)
        self.assertFalse(S.tool_driver(None))

    def test_in_the_list_of_drivers(self):
        path = os.path.join(_env.work_dir('leftovers'), 'cpuz_a1B2c3')
        with open(path, 'wb') as f:
            f.write(b'fixture')
        for change, level in (({}, 'low'), ({'signed_valid': False}, 'medium'), ({'original_name': 'cpuz141.sys'}, 'medium')):
            with mock.patch.object(S, 'reg_subkeys', return_value=['cpuz162']), mock.patch.object(E, 'user_writable', return_value=True), \
                    mock.patch.object(S, 'reg_values', return_value={'Type': 1, 'Start': 3, 'ImagePath': '\\??\\' + path}), \
                    mock.patch.object(E, 'scan_files', return_value=[result(**change)]):
                self.assertEqual([f['level'] for f in S.audit_drivers()], [level], change)


if __name__ == '__main__':
    unittest.main()
