# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Programs hidden inside .NET programs, and what .NET programs do without starting another one (netcode.py, netfiles.py). The samples are
put together in memory by _netprog.py: names and texts in tables, never written to a disk or started. '~~' splits telling words so that
no antivirus takes this file for what it describes."""
import base64
import gzip
import random
import struct
import time
import unittest
import zlib

from tests import _env  # noqa: F401
from tests._netprog import program
from tests.test_net_code import FOLDER, HOST, JOIN, rate, reg
import engine as E
import netcode as C
import netfiles as N

OFF = 'Set-Mp~~Preference -DisableRealtime~~Monitoring $true'
RES = ('m', 'Assembly.GetManifestResource~~Stream', ('c', 'Assembly.GetExecutingAssembly'), 'data')
OBJ = ('m', 'ResourceManager.GetObject', ('n', 'ResourceManager', 'x', 0), 'data')
DEC = ('m', 'ICryptoTransform.TransformFinalBlock', ('m', 'SymmetricAlgorithm.CreateDe~~cryptor', ('n', 'RijndaelManaged')), 0, 0, 0)
LOAD = ('let', 1, ('c', 'Assembly.Load[]', ('var', 0)))
TYPE = ('m', 'Assembly.GetType', ('var', 1), 'A.B')
RUN = ('m', 'MethodBase.Invoke', ('m', 'Type.GetMethod', TYPE, 'Run'), 0, 0)
HOOK = 'https://disc~~ord.com/api/web~~hooks/1/x'
START = ('p', 'Create~~ProcessW', 'x', 'y', 0, 0, 0, 4, 0, 0, 0, 0)
INTO = ('p', 'WriteProcess~~Memory', 0, 0, 0, 0, 0)
AWAKE = ('p', 'Resume~~Thread', 0)
DEFENDER = ('n', 'ManagementClass', r'root\Microsoft\Windows\Defen~~der', 'MSFT_Mp~~Preference', 0)


def wmi(name, value, how='Add'):
    return [('let', 0, DEFENDER), ('let', 1, ('m', 'ManagementObject.GetMethodParameters', ('var', 0), how)), ('m', 'ManagementBaseObject.set_Item!', ('var', 1), name, ('row', value)),
            ('m', 'ManagementObject.InvokeMethod', ('var', 0), how, ('var', 1), 0)]


BAD = {
    'loaded out of itself, started by its entry point': {'Main': [RES, ('let', 0, DEC), LOAD, ('m', 'MethodBase.Invoke', ('m', 'Assembly.get_EntryPoint', ('var', 1)), 0, 0)]},
    'loaded out of itself, started by its name': {'Main': [OBJ, ('let', 0, DEC), LOAD, RUN]},
    'loaded out of itself, InvokeMember': {'Main': [OBJ, ('let', 0, DEC), LOAD, ('m', 'Type.InvokeMember', TYPE, 'Run', 256, 0, 0, 0)]},
    'loaded out of itself, CreateInstance': {'Main': [OBJ, ('let', 0, DEC), LOAD, ('c', 'Activator.CreateInstance', TYPE)]},
    'loaded out of itself, in three methods': {'Get': [OBJ, ('return', DEC)], 'Main': [('let', 0, ('o', 'Get')), LOAD, ('o', 'Go')], 'Go': [RUN]},
    'loaded out of a text': {'Main': [('let', 0, ('c', 'Convert.FromBase64~~String', 'AAAAAAAAAAAA')), LOAD, RUN]},
    'loaded from the internet': {'Main': [('let', 0, ('m', 'WebClient.DownloadData', ('n', 'WebClient'), HOST)), LOAD, RUN]},
    'script without PowerShell': {'Main': [('m', 'PowerShell.Invoke', ('m', 'PowerShell.AddScript', ('c', 'PowerShell.Create'), OFF))]},
    'script in a pipeline': {'Main': [('m', 'CommandCollection.AddScript!', ('m', 'Pipeline.get_Commands', 0), OFF)]},
    'script in a runspace': {'Main': [('m', 'RunspaceInvoke.Invoke', ('n', 'RunspaceInvoke'), OFF)]},
    'command with parameters': {'Main': [('m', 'PowerShell.Invoke', ('m', 'PowerShell.AddParameter', ('m', 'PowerShell.AddCommand', ('c', 'PowerShell.Create'), 'Add-Mp~~Preference'), 'Exclusion~~Path', 'C:\\'))]},
    'command object': {'Main': [('m', 'CommandParameterCollection.Add!', ('m', 'Command.get_Parameters', ('n', 'Command', 'Set-Mp~~Preference')), 'DisableRealtime~~Monitoring', 1)]},
    'antivirus through management': {'Main': wmi('Exclusion~~Path', 'C:\\')},
    'antivirus off through management': {'Main': wmi('DisableRealtime~~Monitoring', 1, 'Set')},
    'started through management': {'Main': [('m', 'ManagementObject.InvokeMethod', ('n', 'ManagementClass', 'Win32_~~Process'), 'Create', ('row', 'power~~shell -c ' + OFF, 0, 0, 0))]},
    'into a program that stands still': {'Main': [START, INTO, ('p', 'QueueUser~~APC', 0, 0, 0), AWAKE]},
    'Firefox passwords to a chat': {'Main': [('c', 'File.ReadAllText', 'logins.js~~on'), ('p', 'PK11SDR_De~~crypt', 0, 0, 0), ('c', 'String.Concat', HOOK, 'a')]},
    'Chrome passwords to a chat': {'Main': [('c', 'File.Copy!', JOIN(FOLDER(28), r'Google\Chrome\User Data\Default\Login~~ Data'), 'x', 1), ('p', 'BCryptDe~~crypt', 0), ('c', 'String.Concat', HOOK, 'a')], 'B': ['encry~~pted_key']},
}
OK = {
    'libraries out of itself': {'Main': [RES, LOAD]},
    'libraries out of itself, encrypted': {'Main': [RES, ('let', 0, DEC), LOAD]},
    'plug-in out of itself': {'Main': [RES, LOAD, RUN]},
    'plug-in from a file, and a setting decrypted': {'Main': [DEC, ('let', 1, ('c', 'Assembly.LoadFrom', 'plugin.dll')), RUN]},
    'asks for a type first, loads another thing later': {'Main': [RES, ('let', 0, DEC), RUN, LOAD]},
    'two different places': {'Main': [DEC], 'Other': [LOAD, RUN]},
    'script of its own': {'Main': [('m', 'PowerShell.Invoke', ('m', 'PowerShell.AddScript', ('c', 'PowerShell.Create'), 'Get-Process | Sort-Object CPU'))]},
    'command of its own': {'Main': [('m', 'PowerShell.AddParameter', ('m', 'PowerShell.AddCommand', ('c', 'PowerShell.Create'), 'Get-ChildItem'), 'Path', 'C:\\')]},
    'starts an editor through management': {'Main': [('m', 'ManagementObject.InvokeMethod', ('n', 'ManagementClass', 'Win32_Process'), 'Create', ('row', 'notepad.exe', 0, 0, 0))]},
    'sets the network card': {'Main': [('let', 0, ('n', 'ManagementClass', 'Win32_NetworkAdapterConfiguration')), ('let', 1, ('m', 'ManagementObject.GetMethodParameters', ('var', 0), 'EnableStatic')),
                                       ('m', 'ManagementBaseObject.set_Item!', ('var', 1), 'IPAddress', '10.0.0.2'), ('m', 'ManagementObject.InvokeMethod', ('var', 0), 'EnableStatic', ('var', 1), 0)]},
    'job with a limit': {'Main': [START, ('p', 'AssignProcessToJobObject', 0, 0), AWAKE]},
    'reports errors to a chat': {'Main': [('c', 'String.Concat', HOOK, 'a'), ('c', 'File.ReadAllText', 'settings.json')]},
}


def small(x):
    return struct.pack('B', len(x)) + x if len(x) < 128 else bytes([len(x) & 127 | 128, len(x) >> 7]) + x


def resource_set(items):
    """What Visual Studio makes of files that are added to a program: {name: bytes or text}."""
    names, data, at = b'', b'', []
    for name, x in items.items():
        at.append(len(names))
        names += small(name.encode('utf-16-le')) + struct.pack('<I', len(data))
        data += b'\x01' + small(x.encode()) if isinstance(x, str) else b'\x20' + struct.pack('<I', len(x)) + x
    kinds = small(b'System.Resources.ResourceReader') + small(b'System.Resources.RuntimeResourceSet')
    head = struct.pack('<III', 0xBEEFCACE, 1, len(kinds)) + kinds + struct.pack('<III', 2, len(items), 0)
    head += b'PADPADP'[:-len(head) % 8]
    head += b'\0' * 4 * len(items) + struct.pack(f'<{len(at)}I', *at)
    return head + struct.pack('<I', len(head) + 4 + len(names)) + names + data


INNER = program({'Main': [reg('LocalMachine', r'SOFT~~WARE\Poli~~cies\Micro~~soft\Windows Defen~~der', 'DisableAnti~~Spyware', 1, True)]}).replace(b'\0' * 64 + b'PE', b'This program cannot be run in DOS mode.'.ljust(64, b'\0') + b'PE', 1)
FINE = program({'Main': [('c', 'Process.Start', 'https://example.org/help')]}).replace(b'\0' * 64 + b'PE', b'This program cannot be run in DOS mode.'.ljust(64, b'\0') + b'PE', 1)
deflate = lambda x: (c := zlib.compressobj(9, zlib.DEFLATED, -15)).compress(x) + c.flush()
WAYS = {'as it is': lambda x: x, 'gzip': gzip.compress, 'gzip with its length': lambda x: struct.pack('<I', len(x)) + gzip.compress(x), 'deflate': deflate, 'zlib': zlib.compress, 'base64': base64.b64encode}
ODD = {'backwards': lambda x: x[::-1], 'each byte changed': lambda x: bytes(y ^ 0x5C for y in x)}


def inside(files):
    r = E.new_result('a.exe')
    subs = E.inside_dotnet(r, program({'Main': ['x']}, files=files), E.new_ctx(), 0)
    return max([x['score'] for x in subs] + [0]), sum(x[0] for x in r['reasons'])


class Loaders(unittest.TestCase):
    def test_harmful_programs_are_high(self):
        for name, methods in BAD.items():
            with self.subTest(name):
                self.assertIn(rate(methods)['level'], ('high', 'critical'))

    def test_everyday_programs_stay_low(self):
        for name, methods in OK.items():
            with self.subTest(name):
                r = rate(methods)
                self.assertEqual(r['level'], 'low', r['reasons'])


def turn(what):
    """A loop over an array of bytes that mixes each with a number. what: how the array is got (only its look, the loop never runs)."""
    return ('code', b'\x16\x13\x05', ('at', 'top'), what, b'\x11\x05', what, b'\x11\x05\x91\x1b\x61\xd2\x9c\x11\x05\x17\x58\x13\x05\x11\x05', what, b'\x8e\x69', ('go', 0x3F, 'top'))


class OwnWay(unittest.TestCase):
    """Made readable by a loop of its own instead of by a cipher that Windows brings along."""
    TURN = [turn(b'\x0e\x00'), ('return', ('a', 0))]

    def test_loaded_and_started(self):
        for name, methods in {
                'a method of its own': {'Turn': self.TURN, 'Main': [('let', 0, ('o', 'Turn', OBJ)), LOAD, RUN]},
                'a method that gives nothing back': {'Turn': self.TURN[:1], 'Main': [('let', 0, RES), ('o', 'Turn', ('var', 0)), LOAD, RUN]},
                'on the spot': {'Main': [('let', 0, RES), turn(b'\x11\x00'), LOAD, RUN]},
                'out of an array': {'Turn': self.TURN, 'Main': [('let', 0, ('o', 'Turn', ('data', 'Byte', b'abcdefgh' * 40))), LOAD, RUN]}}.items():
            with self.subTest(name):
                self.assertIn(rate(methods)['level'], ('high', 'critical'))

    def test_not_what_is_loaded(self):
        for name, methods in {
                'not started': {'Turn': self.TURN, 'Main': [('let', 0, ('o', 'Turn', OBJ)), LOAD]},
                'something else, later': {'Turn': self.TURN, 'Main': [('let', 0, OBJ), LOAD, RUN, ('o', 'Turn', OBJ)]},
                'something else, elsewhere': {'Turn': self.TURN, 'Main': [('let', 0, OBJ), LOAD, RUN], 'B': [('o', 'Turn', OBJ)]},
                'no loop': {'Main': [('let', 0, OBJ), ('code', b'\x11\x00\x16\x17\x1b\x61\xd2\x9c'), LOAD, RUN]}}.items():
            with self.subTest(name):
                self.assertEqual(rate(methods)['level'], 'low')


class Hidden(unittest.TestCase):
    def test_a_program_inside_is_found(self):
        for way, f in {**WAYS, **ODD}.items():
            for files in ([('data', f(INNER))], [('A.Properties.Resources.resources', resource_set({'Title': 'hello', 'Icon': b'\x89PNG' + b'1' * 300, 'data': f(INNER)}))]):
                with self.subTest(way, files=files[0][0]):
                    self.assertGreaterEqual(inside(files)[0], 45)

    def test_an_honest_one_inside_is_no_sign(self):
        for way, f in WAYS.items():
            with self.subTest(way):
                self.assertEqual(inside([('data', f(FINE)), ('B.resources', resource_set({'data': f(FINE)}))]), (0, 0))

    def test_a_disguise_is_a_sign_of_its_own(self):
        for way, f in ODD.items():
            with self.subTest(way):
                self.assertEqual(inside([('data', f(FINE))])[1], 45)

    def test_a_set_of_resources(self):
        items = {'Title': 'hello', 'Long': 'x' * 200, 'data': b'12345'}
        b = resource_set(items)
        self.assertEqual({n: b[a:a + s] for n, a, s in N.packed_set(b)}, {k: x.encode() if isinstance(x, str) else x for k, x in items.items()})

    def test_damaged_ones(self):
        rnd = random.Random(5)
        b = resource_set({'Title': 'hello', 'data': gzip.compress(INNER), 'x': INNER[::-1]})
        for _ in range(1500):
            x = bytearray(b)
            for _ in range(rnd.choice((1, 3, 20))):
                x[rnd.randrange(200 if rnd.random() < .7 else len(x))] = rnd.choice((0, 1, 127, 128, 255, rnd.randrange(256)))
            whole = program({'Main': []}, files=[('a.resources', bytes(x)), ('b', bytes(x[rnd.randrange(300):]))])
            for _, at, size in N.read(whole)[0]:
                N.opened(whole, at, size)
        for x in (b'', b'M', b'\x1f\x8b', b'\0' * 300, b'x\x9c' + b'\xff' * 300):
            N.opened(x, 0, len(x))

    def test_one_built_to_waste_time(self):
        bomb = gzip.compress(FINE + b'\0' * (40 << 20))
        data = program({'Main': []}, files=[(f'a{i}', bomb) for i in range(30)] + [(f'b{i}', resource_set({str(k): b'7' * 300 for k in range(500)})) for i in range(20)])
        t = time.process_time()
        files = N.read(data)[0]
        self.assertLessEqual(len(files), N.MOST_FILES)
        for _, at, size in files[:5]:
            self.assertLessEqual(len(N.opened(data, at, size)[0]), N.MOST_SIZE)
        self.assertLess(time.process_time() - t, 5)

    def test_the_calls_are_bounded(self):
        chain = {f'm{i}': [RES, DEC, ('o', f'm{i + 1}'), ('o', f'm{i + 1}', 'x')] for i in range(300)}
        chain['m300'] = [LOAD, RUN]
        t = time.process_time()
        self.assertIsNotNone(C.read(program(chain)))
        self.assertLess(time.process_time() - t, 5)


if __name__ == '__main__':
    unittest.main()
