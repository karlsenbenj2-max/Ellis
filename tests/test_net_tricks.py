# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""More tricks of .NET programs, read from their code (netcode.py). The programs are put together in memory by _netprog.py: they are only
read, never written to a disk or started. '~~' splits telling words so that no antivirus takes this file for what it describes."""
import unittest

from tests import _env  # noqa: F401
from tests._netprog import program
from tests.test_net_code import FOLDER, HOST, JOIN, RUN, SELF, rate, reg
import coderules as C
import netcode as N

FIND = lambda f, dll='kernel32.dll': ('p', 'GetProcAddress', ('p', 'LoadLibraryA', dll), f)
CALL = lambda f, *x: ('m', 'Delegate.DynamicInvoke', ('c', 'Marshal.GetDelegateForFunction~~Pointer', FIND(f)), *x)
SEND = ('m', 'WebClient.UploadString', ('n', 'WebClient'), HOST, 'x')
SHOT = [('m', 'Graphics.CopyFrom~~Screen!', 0, 0, 0, 0, 0, 0), ('m', 'WebClient.UploadData', ('n', 'WebClient'), HOST, 0)]
AES = ('m', 'SymmetricAlgorithm.CreateEn~~cryptor', ('n', 'RijndaelManaged'))
BAD = {
    'machine code, functions looked up by name': {'Main': [('let', 0, CALL('Virtual~~Alloc', 0, 400, 12288, 64)), ('c', 'Marshal.Co~~py!', ('m', 'WebClient.DownloadData', ('n', 'WebClient'), HOST), 0, 0, 400), CALL('Create~~Thread', 0)]},
    'into another program, functions looked up by name': {'Main': [CALL('Create~~ProcessA', 0), CALL('ZwUnmapView~~OfSection', 0), CALL('Write~~ProcessMemory', 0), CALL('SetThread~~Context', 0), CALL('Resume~~Thread', 0)]},
    'pictures of the screen sent away': {'Main': [('m', 'Control.Hide!', 0), *SHOT, ('c', 'Thread.Sleep!', 60000), reg('CurrentUser', RUN, 'Update', JOIN(FOLDER(26), 'svc.exe'))]},
    'looks for the antivirus and reports': {'Main': [('n', 'ManagementObjectSearcher', r'root\Security~~Center2', 'SELECT * FROM Antivirus~~Product'), ('n', 'TcpClient', '203.0.113.9', 4444), ('m', 'Graphics.CopyFrom~~Screen!', 0, 0, 0, 0, 0, 0)]},
    'locks files and asks for money': {'Lock': [AES, ('c', 'File.WriteAllBytes!', ('c', 'String.Concat', ('a', 0), '.lock~~ed'), 0), ('c', 'File.Delete!', ('a', 0))],
                                       'Main': [('c', 'Directory.GetFiles', FOLDER(5), '*.*', 1), ('c', 'Directory.GetFiles', FOLDER(39), '*.*', 1), ('o', 'Lock', 'x'),
                                                ('c', 'File.WriteAllText!', JOIN(FOLDER(0), 'READ_ME.txt'), 'All your files have been encry~~pted. Send 0.05 bitcoin to get them back.')]},
    'security sites out of reach': {'Main': [('c', 'File.AppendAllText!', JOIN(('c', 'Environment.GetFolderPath', 37), r'drivers\etc\ho~~sts'), '127.0.0.1 www.virus~~total.com\n127.0.0.1 malware~~bytes.com')]},
    'stops the antivirus service': {'Main': [('let', 0, ('n', 'ServiceController', 'Win~~Defend')), ('m', 'ServiceController.Stop!', ('var', 0))]},
    'start-up through a shortcut': {'Main': [('let', 0, ('c', 'Activator.CreateInstance', ('c', 'Type.GetTypeFromProgID', 'WScript.Sh~~ell'))),
                                             ('let', 1, ('c', 'NewLateBinding.LateGet', ('var', 0), 0, 'CreateShort~~cut', ('row', JOIN(FOLDER(7), 'svc.lnk')), 0, 0, 0)),
                                             ('c', 'NewLateBinding.LateSet!', ('var', 1), 0, 'Target~~Path', ('row', JOIN(FOLDER(26), 'svc.exe')), 0, 0)]},
    'wallets collected': {'Main': [('c', 'Directory.GetFiles', JOIN(FOLDER(26), r'Exo~~dus\exodus.wallet')), ('c', 'Directory.GetFiles', JOIN(FOLDER(26), r'Electrum\wal~~lets')), SEND]},
    'camera and microphone': {'Main': [('p', 'capCreateCapture~~WindowA', 'x', 0, 0, 0, 0, 0, 0, 0), ('p', 'mciSend~~StringA', 'record recsound', 0, 0, 0), ('n', 'TcpClient', '203.0.113.9', 4444),
                                       reg('CurrentUser', RUN, 'Update', JOIN(FOLDER(26), 'svc.exe'))]},
    'removes itself': {'Main': [('c', 'File.Copy!', SELF, JOIN(FOLDER(26), 'svc.exe'), 1), ('c', 'Process.Start', 'c~~md.exe', ('c', 'String.Concat', '/c choice /c y /n /d y /t 3 & del "', SELF, '"'))]},
    'dropped program is hidden': {'Main': [('let', 0, JOIN(FOLDER(26), 'svc.exe')), ('c', 'File.WriteAllBytes!', ('var', 0), 0), ('c', 'File.SetAttri~~butes!', ('var', 0), 6), ('c', 'Process.Start', ('var', 0)),
                                           reg('CurrentUser', RUN, 'Update', ('var', 0))]},
    'program out of its own texts': {'Main': [('let', 0, JOIN(('c', 'Path.GetTempPath'), 'a.exe')), ('c', 'File.WriteAllBytes!', ('var', 0), ('c', 'Convert.FromBase64~~String', 'TVqQAAMAAAAEAAAA//8AALgAAAA')), ('c', 'Process.Start', ('var', 0))]},
    'admin through the clean-up task': {'Main': [reg('CurrentUser', 'Enviro~~nment', 'win~~dir', 'cmd.exe /k start %temp%\\a.exe & REM '), ('c', 'Process.Start', 'schta~~sks.exe', r'/run /tn \Microsoft\Windows\DiskCleanup\Silent~~Cleanup /I')]},
}
OK = {
    'plug-in with function pointers': {'Main': [CALL('SetProcessDpiAwarenessContext', 0), FIND('GetSystemTimePreciseAsFileTime')]},
    'picture of the screen kept': {'Main': [('m', 'Graphics.CopyFrom~~Screen!', 0, 0, 0, 0, 0, 0), ('c', 'File.WriteAllBytes!', JOIN(FOLDER(39), 'shot.png'), 0)]},
    'picture of the screen shared by hand': {'Main': SHOT},
    'which antivirus is there': {'Main': [('n', 'ManagementObjectSearcher', r'root\Security~~Center2', 'SELECT * FROM Antivirus~~Product')]},
    'inventory of a company': {'Main': [('n', 'ManagementObjectSearcher', r'root\Security~~Center2', 'SELECT * FROM Antivirus~~Product'), ('n', 'TcpClient', 'inventory.example.org', 443), SEND]},
    'encrypts its settings': {'Main': [AES, ('c', 'File.WriteAllBytes!', JOIN(FOLDER(26), r'MyApp\settings.bin'), 0), ('c', 'Directory.GetFiles', JOIN(FOLDER(26), 'MyApp'), '*.bin', 0)]},
    'backup tool that encrypts': {'Main': [AES, ('c', 'Directory.GetFiles', FOLDER(5), '*.*', 1), ('c', 'File.WriteAllBytes!', r'D:\backup\a.bak', 0), ('c', 'File.Delete!', r'D:\backup\old.bak')]},
    'own service': {'Main': [('let', 0, ('n', 'ServiceController', 'MyAppService')), ('m', 'ServiceController.Stop!', ('var', 0)), ('m', 'ServiceController.Start!', ('var', 0))]},
    'reads the hosts file': {'Main': [('c', 'File.ReadAllText', JOIN(('c', 'Environment.GetFolderPath', 37), r'drivers\etc\hosts'))]},
    'development hosts': {'Main': [('c', 'File.AppendAllText!', JOIN(('c', 'Environment.GetFolderPath', 37), r'drivers\etc\hosts'), '127.0.0.1 myapp.test')]},
    'start-up shortcut of its own': {'Main': [('let', 0, ('c', 'Activator.CreateInstance', ('c', 'Type.GetTypeFromProgID', 'WScript.Shell'))),
                                              ('let', 1, ('c', 'NewLateBinding.LateGet', ('var', 0), 0, 'CreateShortcut', ('row', JOIN(FOLDER(7), 'MyApp.lnk')), 0, 0, 0)),
                                              ('c', 'NewLateBinding.LateSet!', ('var', 1), 0, 'TargetPath', ('row', SELF), 0, 0)]},
    'video call': {'Main': [('p', 'capCreateCaptureWindowA', 'x', 0, 0, 0, 0, 0, 0, 0), ('p', 'mciSendStringA', 'play a.wav', 0, 0, 0), ('n', 'TcpClient', 'call.example.org', 443)]},
    'unpacks a tool of its own': {'Main': [('let', 0, JOIN(('c', 'Path.GetTempPath'), 'MyTool.exe')), ('c', 'File.WriteAllBytes!', ('var', 0), 0), ('c', 'Process.Start', ('var', 0))]},
    'removes its own update': {'Main': [('c', 'Process.Start', 'cmd.exe', '/c timeout 3 & del "%TEMP%\\MyAppSetup.exe"')]},
    'wallet program': {'Main': [('c', 'Directory.GetFiles', JOIN(FOLDER(26), r'Electrum\wallets'))]},
}


class Tricks(unittest.TestCase):
    def test_harmful_programs_are_found(self):
        for name, methods in BAD.items():
            with self.subTest(name):
                self.assertNotEqual(rate(methods)['level'], 'low')

    def test_the_worst_are_high(self):
        for name in BAD:
            if name.startswith(('machine', 'into', 'locks', 'security', 'stops', 'admin')):
                with self.subTest(name):
                    self.assertIn(rate(BAD[name])['level'], ('high', 'critical'))

    def test_everyday_programs_stay_low(self):
        for name, methods in OK.items():
            with self.subTest(name):
                r = rate(methods)
                self.assertEqual(r['level'], 'low', r['reasons'])

    def test_loaded_before_it_is_started(self):
        """Large libraries ask where a program starts in one place and load another in the next: only the right order counts."""
        load, ask, run = ('let', 1, ('c', 'Assembly.Load[]', 0)), ('m', 'Assembly.get_EntryPoint', ('var', 1)), ('m', 'MethodBase.Invoke', 0, 0, 0)
        points = lambda *x: sum(p for p, why in C.net_signs(N.read(program({'Main': list(x)}))) if 'into memory' in why)
        self.assertEqual(points(load, ask, run), 25)
        self.assertEqual(points(ask, run, load), 0)

    def test_a_shortcut_with_types_of_its_own(self):
        """The same shortcut in C# that names the types of Windows' own library for scripts."""
        make = lambda to: {'Main': [('let', 0, ('m', 'WshShell.CreateShort~~cut', ('n', 'WshShell'), JOIN(FOLDER(7), 'svc.lnk'))), ('m', 'IWshShortcut.set_Target~~Path!', ('var', 0), to)]}
        self.assertNotEqual(rate(make(JOIN(FOLDER(26), 'svc.exe')))['level'], 'low')
        self.assertEqual(rate(make(SELF))['level'], 'low')


if __name__ == '__main__':
    unittest.main()
