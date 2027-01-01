# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the code of a .NET program does, read without running it.

A .NET program does not name the functions of Windows that it uses where other programs do, and its commands are put together from
text that is spread over the file. But its code is kept in a simple, documented form (ECMA-335, partition II and III). Here the
tables of the program are read, and those of its methods that call something worth knowing (start a program, write to the
registry, copy a file, fetch from the internet, load a program into memory) are gone through step by step on paper: only text and
numbers are followed, nothing is called. What comes out is the command that would do the same ("reg add ...", "copy ...", the command
line of a started program), so that the rules for running code (coderules.py) rate it like in any other language.

Every size, count and step is limited: a broken or hostile file gives less, never an error or a long wait."""
import bisect
import re
import struct

import nettext as T
from nettext import MOST_TEXT, UNKNOWN, Build, Row, Stream, say as _say

MOST_STEPS = 150_000                    # instructions gone through in one program
MOST_METHODS = 600                      # methods looked into
MOST_LINES = 600
MOST_CODE = 24 << 20
MOST_TEXTS = 4 << 20                    # bytes of the texts in one program
MOST_WORK = 150_000                     # steps of the calculator (work) in one program, and in one call
MOST_CALL = 60_000
DEEP = 3                                # calls into the program's own methods, one inside the other

# ------------------------------------------------------------------------------------------------ the tables (partition II, 22)
_CODED = {'type': (2, (2, 1, 0x1B)), 'const': (2, (4, 8, 0x17)), 'attr': (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)),
          'marshal': (1, (4, 8)), 'secure': (2, (2, 6, 0x20)), 'parent': (3, (2, 1, 0x1A, 6, 0x1B)), 'sem': (1, (0x14, 0x17)), 'method': (1, (6, 10)), 'fwd': (1, (4, 6)),
          'impl': (2, (0x26, 0x23, 0x27)), 'attrtype': (3, (6, 10)), 'scope': (2, (0, 0x1A, 0x23, 1)), 'owner': (1, (2, 6))}
_TABLES = {0: '2SGGG', 1: ('scope', 'S', 'S'), 2: ('4', 'S', 'S', 'type', 4, 6), 3: (4,), 4: '2SB', 5: (6,), 6: ('4', '2', '2', 'S', 'B', 8), 7: (8,), 8: '22S', 9: (2, 'type'),
           10: ('parent', 'S', 'B'), 11: ('2', 'const', 'B'), 12: ('attr', 'attrtype', 'B'), 13: ('marshal', 'B'), 14: ('2', 'secure', 'B'), 15: ('2', '4', 2), 16: ('4', 4), 17: 'B',
           18: (2, 0x14), 19: (0x14,), 20: ('2', 'S', 'type'), 21: (2, 0x17), 22: (0x17,), 23: '2SB', 24: ('2', 6, 'sem'), 25: (2, 'method', 'method'), 26: 'S', 27: 'B',
           28: ('2', 'fwd', 'S', 0x1A), 29: ('4', 4), 30: '44', 31: '4', 32: '422224BSS', 33: '4', 34: '444', 35: '22224BSSB', 36: ('4', 0x23), 37: ('4', '4', '4', 0x23), 38: '4SB',
           39: ('4', '4', 'S', 'S', 'impl'), 40: ('4', '4', 'S', 'impl'), 41: (2, 2), 42: ('2', '2', 'owner', 'S'), 43: ('method', 'B')}


class Broken(Exception):
    pass


class Tables:
    """The names, texts and methods of a .NET program."""
    def __init__(self, m):
        self.m, e = m, struct.unpack_from('<I', m, 60)[0]
        if bytes(m[e:e + 4]) != b'PE\0\0':
            raise Broken
        n, opt = struct.unpack_from('<H', m, e + 6)[0], struct.unpack_from('<H', m, e + 20)[0]
        self.sections = []
        aligned = struct.unpack_from('<I', m, e + 56)[0] >= 0x1000
        for i in range(min(n, 2048)):
            vs, va, rs, rp = struct.unpack_from('<IIII', m, e + 24 + opt + 40 * i + 8)
            rp = rp & ~0x1FF if aligned else rp                     # (as Windows does)
            self.sections.append((va, va + max(vs, rs), rp, rs))
        wide = struct.unpack_from('<H', m, e + 24)[0] == 0x20B
        head = self.at(struct.unpack_from('<I', m, e + 24 + (112 if wide else 96) + 14 * 8)[0])
        meta = self.at(struct.unpack_from('<I', m, head + 8)[0])
        if bytes(m[meta:meta + 4]) != b'BSJB':
            raise Broken
        i = meta + 16 + struct.unpack_from('<I', m, meta + 12)[0]
        parts, i = {}, i + 4
        for _ in range(min(struct.unpack_from('<H', m, i - 2)[0], 64)):
            start, size = struct.unpack_from('<II', m, i)
            name = bytes(m[i + 8:i + 40]).split(b'\0')[0]
            i += 8 + len(name) // 4 * 4 + 4
            parts[name] = meta + start, min(size, max(len(m) - meta - start, 0))        # (of two with the same name the last one counts)
        if b'#~' not in parts and b'#-' not in parts:
            raise Broken
        self.names, self.texts, self.blobs = (parts.get(x, (0, 0)) for x in (b'#Strings', b'#US', b'#Blob'))
        self._rows(parts.get(b'#~') or parts[b'#-'])

    def at(self, rva):
        for lo, hi, raw, size in self.sections:
            if lo <= rva < hi and rva - lo < size:
                return raw + rva - lo
        raise Broken

    def _rows(self, where):
        m, i = self.m, where[0]
        big, valid = m[i + 6], struct.unpack_from('<Q', m, i + 8)[0]
        i += 24
        self.count = [0] * 64
        for t in range(64):
            if valid >> t & 1:
                self.count[t] = struct.unpack_from('<I', m, i)[0] & 0xFFFFFF
                i += 4
        if big & 0x40:
            i += 4
        heap = {'S': 4 if big & 1 else 2, 'G': 4 if big & 2 else 2, 'B': 4 if big & 4 else 2, '2': 2, '4': 4}

        def width(c):
            if c in heap:
                return heap[c]
            if isinstance(c, int):
                return 4 if self.count[c] > 0xFFFF else 2
            bits, of = _CODED[c]
            return 4 if max(self.count[t] for t in of) >= 1 << 16 - bits else 2
        self.form, self.start = {}, {}
        for t in range(44):
            if self.count[t]:
                self.form[t] = struct.Struct('<' + ''.join('HI'[width(c) == 4] for c in _TABLES[t]))
                self.start[t] = i
                i += self.form[t].size * self.count[t]

    def rows(self, t, most=400_000):
        if t not in self.form:
            return []
        f, a = self.form[t], self.start[t]
        n = min(self.count[t], most, max(len(self.m) - a, 0) // f.size)
        return list(f.iter_unpack(bytes(self.m[a:a + n * f.size])))

    def row(self, t, i):
        if not 0 < i <= self.count[t]:
            raise Broken
        return self.form[t].unpack_from(self.m, self.start[t] + (i - 1) * self.form[t].size)

    def name(self, i):
        a, size = self.names
        if not i < size:
            return ''
        x = bytes(self.m[a + i:a + min(i + 512, size)])
        return x.split(b'\0')[0].decode('utf-8', 'replace')

    def _length(self, a):
        x = self.m[a]
        if x < 0x80:
            return a + 1, x
        if x < 0xC0:
            return a + 2, (x & 0x3F) << 8 | self.m[a + 1]
        return a + 4, (x & 0x1F) << 24 | self.m[a + 1] << 16 | self.m[a + 2] << 8 | self.m[a + 3]

    def text(self, i):
        a, size = self.texts
        if not i < size:
            return ''
        a, n = self._length(a + i)
        return bytes(self.m[a:a + min(n & ~1, 2 * 200_000)]).decode('utf-16-le', 'replace')

    def blob(self, i, most=200):
        a, size = self.blobs
        if not i < size:
            return b''
        a, n = self._length(a + i)
        return bytes(self.m[a:a + min(n, most)])


# ------------------------------------------------------------------------------------------------ the instructions (partition III)
def _table():
    """{code: (what follows it, taken from the stack, put on it)}; two-byte codes have 0x100 added."""
    out = {}

    def put(codes, *what):
        for c in codes:
            out[c] = what
    r = range
    put([0, 1, 0xDC, 0x101E, *(0x100 + x for x in (0x13, 0x14, 0x1A, 0x1E))], '', 0, 0)
    put(r(0x02, 0x0A), '', 0, 1)
    put(r(0x0A, 0x0E), '', 1, 0)
    put([0x0E, 0x0F, 0x11, 0x12, 0x1F], '1', 0, 1)
    put([0x10, 0x13], '1', 1, 0)
    put(r(0x14, 0x1F), '', 0, 1)
    put([0x20, 0x22], '4', 0, 1)
    put([0x21, 0x23], '8', 0, 1)
    put([0x25], '', 0, 1)
    put([0x26, 0x7A], '', 1, 0)
    put([0x2A], '', 0, 0)
    put([0x27, 0x28, 0x29, 0x6F, 0x73], 't', 0, 0)
    put([0x2B, 0xDE], 'b', 0, 0)
    put([0x2C, 0x2D], 'b', 1, 0)
    put(r(0x2E, 0x38), 'b', 2, 0)
    put([0x38, 0xDD], 'B', 0, 0)
    put([0x39, 0x3A], 'B', 1, 0)
    put(r(0x3B, 0x45), 'B', 2, 0)
    put([0x45], 's', 1, 0)
    put([*r(0x46, 0x51), 0x65, 0x66, *r(0x67, 0x6F), 0x76, *r(0x82, 0x8C), 0x8E, *r(0xB3, 0xBB), 0xC3, *r(0xD1, 0xD6), 0xE0], '', 1, 1)
    put([*r(0x51, 0x58), 0xDF], '', 2, 0)
    put([*r(0x58, 0x65), *r(0xD6, 0xDC), *r(0x90, 0x9B)], '', 2, 1)
    put([0x70, 0x7D, 0x81], 't', 2, 0)
    put([0x71, 0x74, 0x75, 0x79, 0x7B, 0x7C, 0x8C, 0x8D, 0xA5, 0xC2, 0xC6], 't', 1, 1)
    put([0x72, 0x7E, 0x7F, 0xD0], 't', 0, 1)
    put([0x80], 't', 1, 0)
    put([0x8F, 0xA3], 't', 2, 1)
    put(r(0x9B, 0xA3), '', 3, 0)
    put([0xA4], 't', 3, 0)
    put([0x100], '', 0, 1)
    put(r(0x101, 0x106), '', 2, 1)
    put([0x106, 0x11C], 't', 0, 1)
    put([0x107], 't', 1, 1)
    put([0x109, 0x10A, 0x10C, 0x10D], '2', 0, 1)
    put([0x10B, 0x10E], '2', 1, 0)
    put([0x10F, 0x11D], '', 1, 1)
    put([0x111], '', 1, 0)
    put([0x112, 0x119], '1', 0, 0)
    put([0x115], 't', 1, 0)
    put([0x116], 't', 0, 0)
    put([0x117, 0x118], '', 3, 0)
    return out


_CODES = _table()
_SIZE = {'': 0, '1': 1, '2': 2, '4': 4, '8': 8, 't': 4, 'b': 1, 'B': 4, 's': 4}


# ------------------------------------------------------------------------------------------------ what is followed
START_UP = r'%appdata%\Microsoft\Windows\Start Menu\Programs\Startup'
_FOLDERS = {0: r'%userprofile%\Desktop', 5: r'%userprofile%\Documents', 7: START_UP, 16: r'%userprofile%\Desktop', 24: START_UP, 26: '%appdata%', 28: '%localappdata%', 35: '%programdata%',
            36: r'c:\windows', 37: r'c:\windows\system32', 38: r'c:\program files', 40: '%userprofile%', 41: r'c:\windows\syswow64', 42: r'c:\program files (x86)', 46: r'c:\users\public\documents'}
_ROOTS = {0x80000000: 'hkcr', 0x80000001: 'hkcu', 0x80000002: 'hklm', 0x80000003: 'hku', 0x80000005: 'hkcc'}
_ROOT_FIELDS = {'registry.classesroot': 'hkcr', 'registry.currentuser': 'hkcu', 'registry.localmachine': 'hklm', 'registry.users': 'hku', 'registry.currentconfig': 'hkcc'}
_ROOT_NAMES = {'hkey_current_user': 'hkcu', 'hkey_local_machine': 'hklm', 'hkey_classes_root': 'hkcr', 'hkey_users': 'hku', 'hkey_current_config': 'hkcc'}
ITSELF = '%~f0'
_SELF = {'assembly.get_location', 'assembly.get_codebase', 'application.get_executablepath', 'processmodule.get_filename', 'environment.get_processpath'}

# calls that are written down as they stand, in the look of C#, with the texts they are given
SHOWN = {
    'webclient.downloadfile', 'webclient.downloadfileasync', 'webclient.downloadfiletaskasync', 'webclient.downloaddata', 'webclient.downloaddataasync', 'webclient.downloaddatataskasync',
    'webclient.downloadstring', 'webclient.downloadstringasync', 'webclient.downloadstringtaskasync', 'webclient.uploadfile', 'webclient.uploaddata', 'webclient.uploadstring', 'webclient.uploadvalues',
    'httpclient.getbytearrayasync', 'httpclient.getstringasync', 'httpclient.postasync', 'httpclient.getstreamasync', 'webrequest.create', 'httpwebrequest.create', 'smtpclient.send',
    'assembly.load_bytes', 'appdomain.load_bytes', 'assembly.get_entrypoint', 'convert.frombase64string', 'methodbase.invoke', 'protecteddata.unprotect', 'clipboard.settext', 'clipboard.gettext', 'clipboard.setdataobject',
    'graphics.copyfromscreen', 'tcpclient..ctor', 'tcpclient.connect', 'socket.connect', 'marshal.getdelegateforfunctionpointer', 'marshal.copy', 'delegate.dynamicinvoke',
    'processstartinfo.set_redirectstandardinput', 'process.kill', 'process.getprocessesbyname', 'file.setattributes', 'dnsclient.send', 'eventlog.clear', 'driveinfo.get_drivetype',
    'managementobjectsearcher..ctor', 'managementclass..ctor', 'csharpcodeprovider..ctor', 'codedomprovider.compileassemblyfromsource', 'rijndaelmanaged..ctor', 'processmodule.set_modulename',
    'symmetricalgorithm.createencryptor', 'aes.create', 'aescryptoserviceprovider..ctor', 'aesmanaged..ctor', 'directory.getfiles', 'directory.enumeratefiles', 'file.delete'}
SINKS = SHOWN | {
    'process.start', 'processstartinfo..ctor', 'processstartinfo.set_filename', 'processstartinfo.set_arguments', 'registrykey.setvalue', 'registry.setvalue', 'registrykey.deletevalue',
    'registrykey.deletesubkey', 'registrykey.deletesubkeytree', 'file.copy', 'file.move', 'fileinfo.copyto', 'filesystemproxy.copyfile', 'file.writeallbytes', 'file.writealltext', 'interaction.shell',
    'file.appendalltext', 'servicecontroller.stop',
    # a script or a command for the PowerShell in Windows, which starts no program for it, and a call of Windows' management (WMI)
    'powershell.addscript', 'powershell.addparameter', 'powershell.addargument', 'commandcollection.addscript', 'runspaceinvoke.invoke', 'runspace.createpipeline',
    'commandparametercollection.add', 'managementobject.invokemethod'}
_HOSTED = {'powershell', 'commandcollection', 'runspaceinvoke', 'runspace', 'command', 'commandparametercollection'}
_WMI = {'managementclass', 'managementobject', 'managementbaseobject'}
# How a program that was loaded into memory gets there and is started: the calls of one method, with those that it calls itself
_LOADS = {'assembly.load_bytes', 'appdomain.load_bytes'}
_ASKS = {'assembly.get_entrypoint', 'assembly.gettype', 'assembly.gettypes', 'assembly.getexportedtypes', 'assembly.createinstance', 'newlatebinding.lateget', 'newlatebinding.latecall'}
# (the other door: a module that is added to the program itself. Honest packers use it as well, so it is said with fewer points)
_ADDS = 'assembly.loadmodule'
_ASKS_IT = _ASKS | {'module.resolvemethod', 'module.gettypes', 'module.gettype'}
_RUNS = {'methodbase.invoke', 'type.invokemember', 'activator.createinstance', 'assembly.createinstance', 'newlatebinding.lateget', 'newlatebinding.latecall', 'methodinfo.createdelegate',
         'delegate.createdelegate', 'delegate.dynamicinvoke'}
_DECRYPTS = {'symmetricalgorithm.createdecryptor', 'aes.createdecryptor', 'rijndaelmanaged.createdecryptor', 'aesmanaged.createdecryptor', 'tripledes.createdecryptor', 'des.createdecryptor'}
_OWN = {'assembly.getmanifestresourcestream', 'resourcemanager.getobject', 'resourcemanager.getstream'}
_MADE_ANEW = 'bytes changed one by one'     # (no name of a call: what the steps of a method do, see go)
_FETCHED = {'webclient.downloaddata', 'webclient.downloaddatataskasync', 'httpclient.getbytearrayasync'}
_CHAIN = _LOADS | _ASKS_IT | {_ADDS} | _RUNS | _DECRYPTS | _OWN | _FETCHED | {'convert.frombase64string'}
# Shortcuts are made through a part of Windows that scripts use as well. Its calls carry their names as texts, or belong to a type of its own
LATE = {'newlatebinding.lateget', 'newlatebinding.latecall', 'newlatebinding.lateset', 'type.invokemember'}
_HANDED = ('func`', 'action`')
_BY_NAME = {'interaction.createobject', 'type.gettypefromprogid'}
# functions that put a text together, and those of them (and others) that a program undoes a disguise with
_MAKES_TEXT = {'string.concat', 'string.join', 'string.replace', 'string..ctor', 'stringbuilder.tostring', 'strings.strreverse', 'encoding.getstring', 'utf8encoding.getstring', 'regex.replace',
               'strings.replace', 'strings.join', 'uri.unescapedatastring', 'textreader.readtoend', 'streamreader.readtoend'}
_PAIR = re.compile(rb'(?:\x72...\x70){2,4}\x28(...\x0a)', re.S)      # two to four texts of the program, and a function called with them
_UNDOES = {'strings.strreverse', 'array.reverse', 'enumerable.reverse', 'convert.frombase64string', 'enumerable.select', 'convert.fromhexstring', 'gzipstream..ctor'}
LINKS = {x + '.createshortcut' for x in ('iwshshell', 'iwshshell2', 'iwshshell3', 'wshshell', 'wshshellclass', 'iwshshell_class')} | {
    'iwshshortcut.set_targetpath', 'iwshshortcut.set_arguments'}
_SINK_NAMES = {x.split('.', 1)[1].replace('_bytes', '') for x in SINKS | LATE | LINKS}


class Key(str):
    """A key of the registry that has been opened."""


class Start:
    """What a program is started with (ProcessStartInfo, or the Process it belongs to)."""
    def __init__(self, file='', args=''):
        self.file, self.args, self.told = file, args, False


class Service(str):
    """A service of Windows, by its name."""


class Link:
    """A shortcut that is being made."""
    def __init__(self, place):
        self.place, self.file, self.args = place, '', ''


class Cmdlet:
    """A command that is put together for the PowerShell in Windows."""
    def __init__(self, text=''):
        self.text = text


class Wmi:
    """A part of Windows' management (WMI), and what one of its functions is given."""
    def __init__(self, name):
        self.name, self.values = name, {}


class Method:
    """A function of the program that is handed on (a delegate)."""
    def __init__(self, token):
        self.token = token


class Stop(Exception):
    """The calculator cannot go on."""


_NUMBERS = {'byte', 'sbyte', 'char', 'int16', 'uint16', 'int32', 'uint32', 'int64', 'uint64', 'boolean'}
_near = lambda n, bits: (n + (1 << bits - 1)) % (1 << bits) - (1 << bits - 1)       # noqa: E731  (a number as it fits in so many bits)
_CONV = {0x67: lambda x: _near(x, 8), 0x68: lambda x: _near(x, 16), 0x69: lambda x: _near(x, 32), 0x6A: lambda x: x, 0x6D: lambda x: x & 0xFFFFFFFF, 0x6E: lambda x: x & (1 << 64) - 1,
         0xD1: lambda x: x & 0xFFFF, 0xD2: lambda x: x & 0xFF, 0xD3: lambda x: x, 0xE0: lambda x: x, 0x65: lambda x: _near(-x, 32), 0x66: lambda x: ~x}


def _sum(c, a, b):
    """The instructions that work something out of two numbers."""
    if not isinstance(a, int) or not isinstance(b, int):
        return UNKNOWN
    bits = 32 if abs(a) < 1 << 32 and abs(b) < 1 << 32 else 64
    if c in (0x5C, 0x5E, 0x64):                                         # (without a sign)
        a, b = a & (1 << bits) - 1, b & (1 << bits) - 1
    if 0x5B <= c <= 0x5E:
        if not b:
            return UNKNOWN
        q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
        return q if c < 0x5D else a - q * b
    out = (a + b if c == 0x58 else a - b if c == 0x59 else a * b if c == 0x5A else a & b if c == 0x5F else a | b if c == 0x60 else a ^ b if c == 0x61
           else a << (b & bits - 1) if c == 0x62 else a >> (b & bits - 1))
    return _near(out, bits)


def _true(x):
    return None if isinstance(x, str) and x == UNKNOWN else bool(x) if isinstance(x, int) else True


def _compared(how, a, b):
    """The conditions of the jumps 0x2E to 0x37, or None when it is not known."""
    if isinstance(a, int) and isinstance(b, int):
        if how >= 0x33:
            a, b = a & (1 << 64) - 1, b & (1 << 64) - 1
        k = how - 5 if how > 0x33 else how
        return a == b if how == 0x2E else a != b if how == 0x33 else a >= b if k == 0x2F else a > b if k == 0x30 else a <= b if k == 0x31 else a < b
    if _true(a) is None or _true(b) is None or how not in (0x2E, 0x33, 0x35):
        return None
    return (a is b or isinstance(a, str) and a == b) == (how == 0x2E)   # (an object, mostly compared with nothing at all)


def _follows(m, o, form, c):
    """What stands behind an instruction."""
    if form in ('t', '4', 'B'):
        return struct.unpack_from('<I' if form == 't' else '<i', m, o)[0]
    if form in ('1', 'b'):
        return m[o] if c != 0x1F and form == '1' else struct.unpack_from('<b', m, o)[0]
    return struct.unpack_from('<H', m, o)[0] if form == '2' else 0


def _copied(x):
    if isinstance(x, Row):
        return Row(x.has, x.kind)
    return Build(x.text) if isinstance(x, Build) else Stream(x.data) if isinstance(x, Stream) else x


def _root(key):
    root, _, rest = key.partition('\\')
    return _ROOT_NAMES.get(root.lower(), root) + ('\\' + rest if rest else '')


class Program:
    """A .NET program: .calls (functions of Windows it names), .commands and .shown (what its methods do)."""
    def __init__(self, m):
        self.t = t = Tables(m)
        self.m = m
        self.commands, self.shown, self.texts, self.calls = {}, {}, [], set()
        self.fields, self.refs, self.sigs, self.known, self.sought = {}, {}, {}, {}, set()
        self.trace, self.traces = [], {}                                # the calls of _CHAIN in the method that is gone through, and in others
        self.part = False                                               # not all of it was gone through
        self.steps, self._code, self.given, self.gone = 0, None, None, set()
        self.types = t.rows(1)
        self.members = t.rows(10)
        self.methods = t.rows(6)
        self.native, self.numbers, self.letters, self.live, self.worked, self.shell = {}, {}, {}, None, 0, False
        self.found, self.loops, self.callers, self.inside = {}, {}, {}, 0                                 # texts that were put together; fields being looked up, one for the other
        for flags, who, name, _ in t.rows(0x1C):
            if who & 1 and name:
                n = t.name(name)
                self.native[0x06000000 | who >> 1] = n
                self.calls.add(n.lower())

    # -------------------------------------------------------------------------------- names
    def _type(self, coded):
        kind, i = coded & 3, coded >> 2
        if kind == 1 and 0 < i <= len(self.types):
            return self.t.name(self.types[i - 1][1])
        if kind == 0 and i:
            return self.t.name(self.t.row(2, i)[1])
        return ''

    def _made(self, i):
        """The name of a type that was made out of others (List<string>)."""
        try:
            b = self.t.blob(self.t.row(0x1B, i)[0])
            if b[0] != 0x15:
                return ''
            return self._type(b[2] if b[2] < 0x80 else (b[2] & 0x3F) << 8 | b[3] if b[2] < 0xC0 else 0)
        except (Broken, IndexError):
            return ''

    def _name(self, token):
        """The name of the type behind a token, in lower case."""
        return self._type((token & 0xFFFFFF) << 2 | (token >> 24 == 1)).lower() if token >> 24 in (1, 2) else ''

    def _blob(self, token):
        kind, i = token >> 24, token & 0xFFFFFF
        if kind == 6 and 0 < i <= len(self.methods):
            return self.t.blob(self.methods[i - 1][4])
        return self.t.blob(self.members[i - 1][2]) if kind == 10 and 0 < i <= len(self.members) else b''

    def note(self, x):
        """A text that the program puts together, for the rules that look at its texts (said)."""
        if isinstance(x, str) and 6 <= len(x) and UNKNOWN not in x and len(self.found) < 2000:
            self.found[x] = True

    def pay(self, n):
        """Work on something large counts for more than one step."""
        self.steps += n
        self.worked += n

    def letter(self, token):
        """Is the last thing that this function is given one letter (and not a number, or an array of letters)?"""
        if token not in self.letters:
            b = self._blob(token)
            self.letters[token] = len(b) > 3 and b[-1] == 3 and b[-2] != 0x1D
        return self.letters[token]

    def filled(self, row, field):
        """An array out of the constants that the compiler has put into the file."""
        wide = {'byte': 1, 'sbyte': 1, 'boolean': 1, 'char': 2, 'int16': 2, 'uint16': 2, 'int32': 4, 'uint32': 4, 'int64': 8, 'uint64': 8}.get(row.kind)
        if wide and field.token >> 24 == 4:
            for rva, of in self.t.rows(0x1D):
                if of == field.token & 0xFFFFFF:
                    a, n = self.t.at(rva), len(row.has)
                    row.has = [int.from_bytes(self.m[k:k + wide], 'little', signed=row.kind in ('sbyte', 'int16', 'int32', 'int64')) for k in range(a, a + n * wide, wide)]
                    return

    def ref(self, token):
        """'type.method' of a method or a field, in lower case."""
        if token in self.refs:
            return self.refs[token]
        kind, i, out = token >> 24, token & 0xFFFFFF, ''
        if kind == 0x2B:
            c = self.t.row(0x2B, i)[0]
            out = self.ref((0x0A000000 if c & 1 else 0x06000000) | c >> 1)
        elif kind == 0x0A and 0 < i <= len(self.members):
            parent, name, _ = self.members[i - 1]
            of, at = parent & 7, parent >> 3
            out = (self._type(at << 2 | of) if of < 2 else self._made(at) if of == 4 else '').lower() + '.' + self.t.name(name).lower()
            if out in ('assembly.load', 'appdomain.load') and b'\x1d\x05' in self.t.blob(self.members[i - 1][2]):
                out += '_bytes'
        self.refs[token] = out
        return out

    def sig(self, token):
        """(number of things taken from the stack, does it give something back?)"""
        if token in self.sigs:
            return self.sigs[token]
        kind, i = token >> 24, token & 0xFFFFFF
        if kind == 0x2B:
            c = self.t.row(0x2B, i)[0]
            out = self.sig((0x0A000000 if c & 1 else 0x06000000) | c >> 1)
        else:
            if kind == 6 and 0 < i <= len(self.methods):
                b = self.t.blob(self.methods[i - 1][4])
            elif kind == 10 and 0 < i <= len(self.members):
                b = self.t.blob(self.members[i - 1][2])
            elif kind == 0x11:
                b = self.t.blob(self.t.row(0x11, i)[0])
            else:
                raise Broken
            k = 1
            if b[0] & 0x10:
                k += 1 if b[k] < 0x80 else 2
            n, k = (b[k], k + 1) if b[k] < 0x80 else ((b[k] & 0x3F) << 8 | b[k + 1], k + 2)
            while b[k] in (0x1F, 0x20):                                 # (a remark about the type that follows)
                k += 2 if b[k + 1] < 0x80 else 3
            out = n + (1 if b[0] & 0x20 and not b[0] & 0x40 else 0), b[k] != 1
        self.sigs[token] = out
        return out

    # -------------------------------------------------------------------------------- finding the methods worth a look
    def body(self, i):
        """(start, end) of the instructions of method i (counted from 1)."""
        rva = self.methods[i - 1][0]
        if not rva:
            return None
        a = self.t.at(rva)
        h = self.m[a]
        if h & 3 == 2:
            return a + 1, a + 1 + (h >> 2)
        if h & 3 != 3:
            return None
        return a + 12, min(a + 12 + struct.unpack_from('<I', self.m, a + 4)[0], len(self.m))

    def places(self):
        """[(offset of a method, its number)], sorted."""
        out = []
        for i, x in enumerate(self.methods, 1):
            if x[0]:
                try:
                    out.append((self.t.at(x[0]), i))
                except Broken:
                    pass
        out.sort()
        return out

    def _hits(self, codes, kind):
        """(offset, token) of every place where one of these instructions is followed by a token of this kind."""
        return ((m.start() + self.at[0][0], m[1]) for m in re.finditer(b'[' + codes + b'](?=([\\s\\S]{3})' + re.escape(bytes([kind])) + b')', self.code()))

    def _in(self, offset):
        return self.at[bisect.bisect_right(self.starts, offset) - 1][1]

    def _users(self, codes, tokens, most):
        """The methods with one of these instructions and tokens in them."""
        out, ends = {}, {}
        for x in tokens if self.at else ():
            ends.setdefault(x >> 24, set()).add(struct.pack('<I', x)[:3])
        for kind, them in ends.items():
            if kind not in self.callers:                                # {token: [(instruction, offset)]}, once for all questions
                self.callers[kind] = index = {}
                for x in self._hits(b'\x28\x6f\x73', kind):
                    index.setdefault(x[1], []).append(x[0])
            for token in them & self.callers[kind].keys():
                for at in self.callers[kind][token]:
                    if self.m[at] in codes:
                        out[self._in(at)] = True
                        if len(out) >= most:
                            return out
        return out

    def code(self):
        """The part of the file that holds the methods."""
        if self._code is None:
            last = self.body(self.at[-1][1])
            self._code = bytes(self.m[self.at[0][0]:min(last[1] if last else 0, self.at[0][0] + MOST_CODE)])
        return self._code

    # -------------------------------------------------------------------------------- going through a method
    def field(self, token):
        """What a field of the program holds, when it is given a plain text somewhere (its settings, mostly)."""
        if token not in self.fields and token not in self.sought and token >> 24 == 4 and len(self.sought) < 300 and self.inside < 8:
            self.sought.add(token)
            if self.given is None:                                      # {field: the methods that set it}
                self.given = {}
                for at, x in self._hits(b'\x80\x7d', 4):
                    who = self.given.setdefault(x, [])
                    if len(who) < 3 and (i := self._in(at)) not in who:
                        who.append(i)
            quiet, self.quiet, live, self.live = self.quiet, True, self.live, None
            self.inside += 1
            try:
                for i in self.given.get(struct.pack('<I', token)[:3], ()):
                    if i not in self.gone and token not in self.fields:  # (once through a method finds all the fields it sets)
                        self.gone.add(i)
                        self.go(i, None, DEEP)
            finally:
                self.quiet, self.live = quiet, live
                self.inside -= 1
        return self.fields.get(token)

    def held(self, token):
        """field(), with numbers, and as the calculator has it."""
        if self.live is not None and token in self.live:
            return self.live[token]
        x = self.field(token)
        if x is None:
            x = self.numbers.get(token)
        if self.live is not None:
            if x is None and token >> 24 == 4:
                try:
                    x = 0 if self.t.name(self.t.row(4, token & 0xFFFFFF)[1]).startswith('<>9__') else None      # (where the compiler keeps a function that was used before)
                except (Broken, IndexError):
                    pass
            if isinstance(x, (Row, Build, Stream)):
                self.pay(T.cost([x]))
                x = _copied(x)
            if x is not None:
                self.live[token] = x
        return x

    def line(self, x):
        if not self.quiet and len(self.commands) < MOST_LINES:
            self.commands[x[:MOST_TEXT].replace('\n', ' ').replace('\r', ' ')] = True

    def show(self, name, args):
        if not self.quiet and len(self.shown) < MOST_LINES:
            self.shown[name + '(' + ', '.join('"' + _say(a)[:MOST_TEXT] + '"' for a in args) + ')'] = True

    def tell(self, s):
        if not s.told and (s.file or s.args) and not self.quiet:
            s.told = True
            self.line((_say(s.file) + ' ' + _say(s.args)).strip())

    def call(self, name, token, args, new, deep):
        """What a call gives back. Texts and folders are worked out; what changes something is written down."""
        kind, _, what = name.partition('.')
        if name in _CHAIN and self.live is None and len(self.trace) < 400:
            self.trace.append(name)
        a = args[1:] if len(args) > 1 else []                           # (for the methods of an object: without the object)
        first = args[0] if args else None
        if name in ('enumerable.select', 'enumerable.where') and len(args) == 2 and isinstance(args[1], Method):
            return self.each(what, args[0], args[1], deep)
        if name == 'runtimehelpers.initializearray' and len(args) == 2 and isinstance(first, Row) and isinstance(args[1], T.Place):
            self.filled(first, args[1])
            return UNKNOWN
        self.pay(T.cost(args))
        known = T.answer(name, args, self.letter(token))
        if known is not T.NOT_HERE:
            if name in _MAKES_TEXT:
                self.note(known)
            return known
        if kind == 'string':
            if what in ('trim', 'tostring', 'normalize', 'intern', 'copy', 'trimstart', 'trimend') and args:
                return first
        elif kind == 'path':
            if what == 'combine':
                parts = [_say(y).strip('\\/') if k else _say(y).rstrip('\\/') for k, y in enumerate([y for x in args for y in (x.has if isinstance(x, Row) else [x])])]
                return '\\'.join(parts)[:MOST_TEXT]
            if what == 'gettemppath':
                return '%temp%\\'
            if what == 'gettempfilename':
                return '%temp%\\tmp.tmp'
            if what == 'getfullpath' and args:
                return first
            if what in ('getfilename', 'getfilenamewithoutextension') and args:
                return _say(first).rsplit('\\', 1)[-1] if first != ITSELF else '%~n0'
        elif kind == 'environment':
            if what == 'getfolderpath' and args:
                return _FOLDERS.get(first, UNKNOWN)
            if what == 'getenvironmentvariable' and args:
                return '%' + _say(first) + '%'
            if what == 'expandenvironmentvariables' and args:
                return first
            if what == 'get_systemdirectory':
                return r'c:\windows\system32'
            if what == 'getcommandlineargs':
                return ITSELF
        elif kind == 'convert' and what == 'frombase64string' and isinstance(first, str) and 8 <= len(first) <= MOST_TEXT:
            self.show(name, ())
            return T.from_base64(first)
        elif kind in ('registrykey', 'registry'):
            if what == 'openbasekey' and args:
                return Key(_ROOTS.get(first & 0xFFFFFFFF, 'hk') if isinstance(first, int) else 'hk')
            if what in ('opensubkey', 'createsubkey') and a:
                return Key((_say(first) if isinstance(first, Key) else 'hk') + '\\' + _say(a[0]).strip('\\'))
            if what == 'setvalue':
                key, rest = (_root(_say(first)), a) if kind == 'registry' else (_say(first) if isinstance(first, Key) else 'hk\\' + UNKNOWN, a)
                if len(rest) >= 2:
                    n = _say(rest[0])
                    self.line(f'reg add "{key}" ' + (f'/v {n}' if n else '/ve') + f' /d {_say(rest[1])}')
            elif what in ('deletevalue', 'deletesubkey', 'deletesubkeytree') and a:
                self.line(f'reg delete "{_say(first) if isinstance(first, Key) else "hk"}' + (f'" /v {_say(a[0])}' if what == 'deletevalue' else f'\\{_say(a[0])}"') + ' /f')
        elif kind == 'processstartinfo':
            if new:
                return Start(*(x for x in args[:2])) if args else Start()
            if isinstance(first, Start) and a:
                if what == 'set_filename':
                    first.file = a[0]
                elif what == 'set_arguments':
                    first.args = a[0]
        elif kind == 'process':
            if new:
                return Start()
            if what == 'get_startinfo':
                return first if isinstance(first, Start) else Start()
            if what == 'set_startinfo' and isinstance(first, Start) and isinstance(a[0] if a else None, Start):
                first.file, first.args, a[0].told = a[0].file, a[0].args, True
            if what == 'start' and args:
                if isinstance(first, Start):
                    self.tell(first)
                else:
                    self.line((_say(first) + ' ' + (_say(args[1]) if len(args) > 1 else '')).strip())
                self.show('process.start', [first.file if isinstance(first, Start) else first])
                return first if isinstance(first, Start) else Start()
        elif kind == 'servicecontroller':
            if new:
                return Service(_say(first) if args else UNKNOWN)
            if what == 'stop' and isinstance(first, Service):
                self.line(f'net stop "{first}"')
        elif kind in _HOSTED:
            return self.hosted(kind, what, args, new)
        elif self.shell and what == 'invoke' and name.startswith(_HANDED):
            self.late('run', a)
        elif name in LATE or name in LINKS:
            return self.late(what, args)
        elif kind == 'interaction' and what == 'shell' and args:
            self.line(_say(first))
        elif kind == 'file' and what in ('copy', 'move') and len(args) > 1 or kind == 'fileinfo' and what == 'copyto' and a or what == 'copyfile' and len(args) > 2:
            x, y = args[-2:] if kind == 'filesystemproxy' else args[:2]
            self.line(f'copy "{_say(x)}" "{_say(y)}"')
        elif kind == 'file' and what in ('appendalltext', 'writealltext') and len(args) > 1 and 'drivers\\etc\\' in _say(first).lower():
            for x in _say(args[1]).split('\n')[:20]:
                self.line(f'echo {x.strip()} >> {_say(first)}')
        elif kind == 'file' and what in ('writeallbytes', 'writealltext') and args:
            self.show('file.' + what, args[:1] if what == 'writeallbytes' else args[:2])
            self.written(first)
        elif kind == 'fileinfo' and new and args:
            return first
        elif kind == 'driveinfo' and what in ('get_name', 'tostring', 'get_rootdirectory'):
            return '%d:\\'
        if name in _SELF:
            return ITSELF
        if kind == 'webclient' and what.startswith('downloadfile') and len(args) > 2:
            self.written(args[2])
        if name in SHOWN:
            self.show(name.replace('..ctor', ''), args if new or len(args) < 2 or what in ('load_bytes', 'getprocessesbyname', 'create', 'unprotect', 'copy', 'settext', 'gettext', 'setattributes') else a)
        if kind in _WMI:
            return self.managed(what, args, new)
        return Start() if new and kind == 'process' else UNKNOWN

    def hosted(self, kind, what, args, new):
        """The PowerShell in Windows, used without its program: the same script or command as a line for it."""
        first, given = args[0] if args else None, [x for x in args if isinstance(x, str) and x != UNKNOWN]
        if what in ('addscript', 'createpipeline') or kind == 'runspaceinvoke' and not new:
            if given and len(given[0]) <= 2000:                         # (a long one is read by netfiles.py)
                self.line('powershell -command ' + given[0])
        elif kind == 'powershell' and what == 'create':
            return Cmdlet()
        elif kind == 'command' and new or what == 'addcommand':
            x = first if isinstance(first, Cmdlet) else Cmdlet()
            x.text = given[0][:MOST_TEXT] if given else ''
            return x
        elif what in ('addparameter', 'addargument') or kind == 'commandparametercollection' and what == 'add':
            if isinstance(first, Cmdlet) and first.text and len(args) > 1 and len(first.text) < 4000:
                first.text += (' ' if what == 'addargument' else ' -') + ' '.join(_say(x) for x in args[1:3])
                self.line('powershell -command ' + first.text)
        return first if isinstance(first, Cmdlet) else UNKNOWN

    def managed(self, what, args, new):
        """Windows' management (WMI): a program that it starts, and the settings of the antivirus that it changes."""
        first, a = args[0] if args else None, args[1:]
        if new:
            return Wmi(' '.join(x for x in args if isinstance(x, str) and x != UNKNOWN).lower())
        if not isinstance(first, Wmi):
            return UNKNOWN
        if what == 'getmethodparameters':
            return Wmi(first.name)
        if what in ('set_item', 'setpropertyvalue') and len(a) > 1 and len(first.values) < 50:
            first.values[_say(a[0]).lower()] = _say(a[1])
        elif what == 'invokemethod' and a:
            x = next((x for x in a[1:] if isinstance(x, (Wmi, Row))), None)
            how, values = _say(a[0]).lower(), x.values if isinstance(x, Wmi) else {}
            if first.name.endswith('win32_process') and how == 'create' and x:
                self.line(values.get('commandline', '') or _say(x.has[0]) if isinstance(x, Wmi) or x.has else '')
            elif first.name.endswith('msft_mppreference') and how in ('add', 'set'):
                for k, v in values.items():
                    self.line(f'powershell -command {how}-mppreference -{k} {v}')
        return UNKNOWN

    def loader(self):
        """Did the calls in this method load a program into memory and then start it? Then where that came from is written down."""
        t = self.trace
        for loads, asks, word_for_it in ((_LOADS, _ASKS, 'loads_and_starts'), ({_ADDS}, _ASKS_IT, 'adds_and_starts')):
            at = next((k for k, x in enumerate(t) if x in loads), -1)
            if at < 0 or not asks.intersection(t[at:]) or not _RUNS.intersection(t[at:]):
                continue
            found = [word for word, them in (('decrypted', _DECRYPTS), ('fetched', _FETCHED), ('text', {'convert.frombase64string'}), ('own way', {_MADE_ANEW}), ('own file', _OWN)) if them.intersection(t[:at])]
            if found:
                self.shown[word_for_it + '("' + '", "'.join(found) + '")'] = True

    def late(self, what, args):
        """Calls of an object that is only known by its name (WScript.Shell), as far as they make a shortcut."""
        flat = [y for x in args for y in (x.has if isinstance(x, Row) else [x])]
        names = [_say(x).lower() for x in flat]
        if what == 'createshortcut' or 'createshortcut' in names:
            rest = flat[names.index('createshortcut') + 1:] if 'createshortcut' in names else flat[1:]
            return Link(next((str(x) for x in rest if isinstance(x, str) and x != UNKNOWN), UNKNOWN))
        if self.shell and not isinstance(flat[0] if flat else None, Link):
            k = next((k for k, x in enumerate(names) if x in ('run', 'exec', 'shellexecute')), -1 if what in ('run', 'exec', 'shellexecute') else None)
            rest = [str(x) for x in flat[k + 1:] if isinstance(x, str) and x != UNKNOWN] if k is not None else []
            if rest:
                self.line(' '.join(rest))
        link = next((x for x in args if isinstance(x, Link)), None)
        for which, field in (('targetpath', 'file'), ('arguments', 'args')):
            if link and (what == 'set_' + which or which in names):
                rest = flat[names.index(which) + 1:] if which in names else flat[1:]
                setattr(link, field, next((str(x) for x in rest if isinstance(x, str) and x != UNKNOWN), UNKNOWN))
                self.line(f'$s = $w.CreateShortcut("{link.place}"); $s.Arguments = "{link.args}"; $s.TargetPath = "{link.file}"')
        return UNKNOWN

    def written(self, place):
        """A file that is written: worth a line only in the folder whose programs Windows starts."""
        if START_UP.lower() in _say(place).lower():
            self.line(f'copy "%x" "{_say(place)}"')

    def go(self, i, given, deep):
        """Goes through method i, with what it was given. Returns what it gives back."""
        where = self.body(i)
        if not where:
            return UNKNOWN
        m, (o, end) = self.m, where
        start, stack, places, after, back, sure = o, [], {}, {}, UNKNOWN, True
        given = given or []
        made = []
        mixed = -99

        def pop(n):
            if not n:
                return []
            out = stack[-n:]
            del stack[-n:]
            return [UNKNOWN] * (n - len(out)) + out
        while o < end:
            self.steps += 1
            if self.steps > MOST_STEPS:
                break
            if o in after:
                if not sure:
                    stack = after[o]
                sure = True
            c = m[o]
            o += 1
            if c == 0xFE:
                c = 0x100 + m[o]
                o += 1
            if c not in _CODES:
                break
            if c == 0x61:
                mixed = self.steps
            elif (c == 0x9C or c == 0x52) and self.steps - mixed < 8 and self.live is None and _MADE_ANEW not in self.trace and self.turns_back(i):
                self.trace.append(_MADE_ANEW)                           # (a number mixed with another and put into an array of bytes, in a loop)
            form, takes, gives = _CODES[c]
            v = _follows(m, o, form, c)
            if form == 's':
                o += 4 * min(struct.unpack_from('<I', m, o)[0], 100_000)
            o += _SIZE[form]
            if c in (0x28, 0x6F, 0x73):
                n, gives = self.sig(v)
                new = c == 0x73
                args = pop(n - 1 if new else n)
                name = self.ref(v)
                if new and args and isinstance(args[-1], Method):
                    x = args[-1]
                elif name:
                    x = self.call(name, v, args, new, deep)
                    if isinstance(x, Start) and x not in made:
                        made.append(x)
                elif v in self.native:
                    self.show(self.native[v].lower(), args)
                    x = UNKNOWN
                else:
                    x = self.own(v, [UNKNOWN] + args if new else args, deep)
                    x = UNKNOWN if new else x
                if gives or new:
                    stack.append(x)
                continue
            if self.simple(c, v, stack, places, given, pop):
                pass
            elif c == 0x2A:
                if stack and back == UNKNOWN:
                    back = stack[-1]
                stack, sure = [], False
            else:
                pop(takes)
                if form in ('b', 'B') and v > 0 and len(after) < 5000:
                    after.setdefault(o + v, list(stack))
                if c in (0x2B, 0x38, 0xDD, 0xDE, 0x7A):
                    if c in (0xDD, 0xDE, 0x7A):
                        stack = []
                    sure = False
                    if o not in after:                                  # (nothing jumps here: a handler, or the top of a loop)
                        sure, stack = True, stack if c in (0x2B, 0x38) else []
                stack.extend([UNKNOWN] * gives)
            if len(stack) > 500:
                del stack[:-100]
        for x in made:
            self.tell(x)
        return back

    def simple(self, c, v, stack, places, given, pop):
        """One instruction that only moves or changes a value. False for all others."""
        if c == 0x72:
            stack.append(self.t.text(v & 0xFFFFFF)[:MOST_TEXT])
        elif c == 0x25:
            stack.append(stack[-1] if stack else UNKNOWN)
        elif 0x02 <= c <= 0x05 or c in (0x0E, 0x0F, 0x109, 0x10A):
            k = c - 2 if c < 6 else v
            stack.append(given[k] if k < len(given) else UNKNOWN)
        elif 0x06 <= c <= 0x09 or c in (0x11, 0x12, 0x10C, 0x10D):
            stack.append(places.get(c - 6 if c < 10 else v, UNKNOWN))
        elif 0x0A <= c <= 0x0D or c in (0x13, 0x10E):
            places[c - 10 if c < 14 else v] = pop(1)[0]
        elif 0x15 <= c <= 0x1E:
            stack.append(c - 0x16)
        elif c in (0x1F, 0x20):
            stack.append(v)
        elif c in (0x7E, 0x7F):
            name = self.ref(v) if v >> 24 == 10 else ''
            x = Key(_ROOT_FIELDS[name]) if name in _ROOT_FIELDS else '' if name == 'string.empty' else self.held(v)
            stack.append(UNKNOWN if x is None else x)
        elif c in (0x7B, 0x7C):
            pop(1)
            x = self.held(v)
            stack.append(UNKNOWN if x is None else x)
        elif c in (0x80, 0x7D):
            x = pop(1 if c == 0x80 else 2)[-1]
            if self.live is not None:
                self.live[v] = x
            elif isinstance(x, int):
                self.numbers.setdefault(v, x)
            elif x != UNKNOWN and v not in self.fields:
                self.fields[v] = x
        elif c == 0x8D:
            n, kind = pop(1)[0], self._name(v)
            kind = kind if kind in _NUMBERS else ''
            self.pay(n // 64 if isinstance(n, int) and 0 < n <= T.MOST_ITEMS else 0)
            stack.append(Row([0] * n if kind and isinstance(n, int) and 0 <= n <= T.MOST_ITEMS else (), kind))
        elif 0x9B <= c <= 0xA2 or c == 0xA4:
            row, k, x = pop(3)
            if isinstance(row, Row):
                if isinstance(k, int) and 0 <= k < len(row.has):
                    row.has[k] = x & 255 if row.kind == 'byte' and isinstance(x, int) else x
                elif not row.kind and len(row.has) < 200:
                    row.has.append(x)
        elif 0x90 <= c <= 0x9A or c == 0xA3:
            row, k = pop(2)
            stack.append(T.FUNCTIONS['list`1.get_item'](row, k) if isinstance(row, Row) else UNKNOWN)
        elif c == 0x8E:
            stack.append(T.FUNCTIONS['list`1.get_count'](pop(1)[0]))
        elif c in (0x8C, 0xA5):                                         # (into an object and out of it: here a letter becomes text)
            x = pop(1)[0]
            if self._name(v) == 'char':
                x = chr(x) if c == 0x8C and isinstance(x, int) and 0 <= x < 0x110000 else ord(x) if c == 0xA5 and isinstance(x, str) and len(x) == 1 else x
            stack.append(x)
        elif c in (0x74, 0x75, 0x79):                                   # (the same thing under another type)
            pass
        elif 0x58 <= c <= 0x64:
            stack.append(_sum(c, *pop(2)))
        elif c in _CONV:
            x = pop(1)[0]
            stack.append(_CONV[c](x) if isinstance(x, int) else UNKNOWN)
        elif c == 0x106:
            stack.append(Method(v))
        elif c == 0xD0:
            stack.append(T.Place(v))
        else:
            return False
        return True

    def each(self, what, of, method, deep):
        """Select and Where: a small function of the program, for each item."""
        items = of.has if isinstance(of, Row) else [ord(x) for x in of] if isinstance(of, str) and of != UNKNOWN else None
        if items is None or len(items) > MOST_TEXT or deep >= DEEP or self.worked > MOST_WORK:
            return UNKNOWN
        self.pay(len(items) // 8)
        try:
            n, i = self.sig(method.token)[0], method.token & 0xFFFFFF
            out = [self.work(i, [UNKNOWN] * (n - 1) + [x], deep + 1) for x in items]
        except (Stop, Broken, struct.error, IndexError, KeyError):
            return UNKNOWN
        if what == 'where':
            return Row((x for x, y in zip(items, out) if y == 1), of.kind if isinstance(of, Row) else 'char')
        b = self._blob(method.token)
        return Row(out, {3: 'char', 5: 'byte'}.get(b[2] if len(b) > 2 else 0, ''))

    def work(self, i, given, deep, loose=False):
        """Works out what method i gives back, with its loops: the calculator. Only text and numbers are worked on; a call of anything
        else gives UNKNOWN, and a choice that depends on it ends the attempt (Stop) or, when it is loose, is taken as "no"."""
        where = self.body(i)
        if not where or where[1] - where[0] > 4000:
            raise Stop
        m, (start, end) = self.m, where
        o, stack, places, given, steps, made = start, [], {}, list(given or []), 0, []

        def pop(n):
            if len(stack) < n:
                raise Stop
            out = stack[len(stack) - n:]
            del stack[len(stack) - n:]
            return out
        while True:
            steps += 1
            self.worked += 1
            if steps > (MOST_CALL // 3 if loose else MOST_CALL) or self.worked > MOST_WORK or not start <= o < end or len(stack) > 200:
                raise Stop
            c = m[o]
            o += 1
            if c == 0xFE:
                c = 0x100 + m[o]
                o += 1
            if c not in _CODES:
                raise Stop
            form, takes, gives = _CODES[c]
            v = _follows(m, o, form, c)
            if form == 's':
                n = struct.unpack_from('<I', m, o)[0]
                x, o = pop(1)[0], o + 4 + 4 * n
                if not isinstance(x, int) or n > 5000:
                    raise Stop
                if 0 <= x < n:
                    o += struct.unpack_from('<i', m, o - 4 * n + 4 * x)[0]
                continue
            o += _SIZE[form]
            if c in (0x28, 0x6F, 0x73):
                n, back = self.sig(v)
                new = c == 0x73
                args = pop(n - 1 if new else n)
                name = self.ref(v)
                if new and args and isinstance(args[-1], Method):
                    x = args[-1]
                elif name:
                    x = self.call(name, v, args, new, deep)
                    if isinstance(x, Start) and x not in made:
                        made.append(x)
                elif v in self.native or v >> 24 != 6 or new or deep >= DEEP:
                    x = UNKNOWN
                else:
                    x = self.work(v & 0xFFFFFF, args, deep + 1, loose)
                if back or new:
                    stack.append(x)
            elif c == 0x2A:
                for x in made:
                    self.tell(x)
                return stack[-1] if stack else UNKNOWN
            elif c in (0x2B, 0x38, 0xDD, 0xDE):
                stack = stack if c in (0x2B, 0x38) else []
                o += v
            elif 0x2C <= c <= 0x44:
                how = c - 0x0D if c >= 0x38 else c
                x = pop(1 if how < 0x2E else 2)
                yes = (_true(x[0]) if how == 0x2D else None if _true(x[0]) is None else not _true(x[0])) if how < 0x2E else _compared(how, *x)
                if yes is None and not loose:
                    raise Stop
                if yes:
                    o += v
            elif c in (0x101, 0x102, 0x103, 0x104, 0x105):
                yes = _compared({0x101: 0x2E, 0x102: 0x30, 0x103: 0x35, 0x104: 0x32, 0x105: 0x37}[c], *pop(2))
                stack.append(UNKNOWN if yes is None else int(yes))
            elif c in (0x10, 0x10B):
                given[v:v + 1] = pop(1)
            elif c == 0x14:
                stack.append(0)
            elif c == 0x7A:
                raise Stop
            elif not self.simple(c, v, stack, places, given, pop):
                pop(takes)
                stack.extend([UNKNOWN] * gives)

    def worked_out(self, i, args, deep):
        """work(), with copies of what it is given, so that an attempt that fails leaves nothing behind. (did it work, what came out)"""
        if self.worked > MOST_WORK:
            return False, UNKNOWN
        self.pay(T.cost(args))
        mine, quiet, live = [_copied(x) for x in args], self.quiet, self.live
        self.quiet, self.live = True, {} if live is None else live
        try:
            out = self.work(i, mine, deep)
        except (Stop, Broken, struct.error, IndexError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
            return False, UNKNOWN
        finally:
            self.quiet, self.live = quiet, live
        for old, new in zip(args, mine):
            if isinstance(old, (Row, Build, Stream)):
                old.__dict__.update(new.__dict__)
        return True, out

    def own(self, token, args, deep):
        """A call into the program itself: gone into when it was given something known, or gives a text back."""
        i = token & 0xFFFFFF
        known = any(isinstance(x, (Row, Build, Stream)) or isinstance(x, str) and x != UNKNOWN for x in args)
        last = deep >= DEEP                                             # (where a field is given its value, only a text that is decoded is followed)
        if token >> 24 != 6 or last and not (known and self.inside) or not 0 < i <= len(self.methods):
            return UNKNOWN
        told = tuple(_say(x) for x in args)
        k = i, told if any(x != UNKNOWN for x in told) else ()
        if k in self.known:
            self.trace += self.traces.get(i, ())[:400 - len(self.trace)]
            return self.known[k]
        where = self.body(i)
        if not where or where[1] - where[0] > 4000:
            return UNKNOWN
        self.known[k] = UNKNOWN                                         # (it may call itself)
        # (worth the work when it is given a text or an array, or makes something with a loop)
        fine, worked = self.worked_out(i, args, min(deep, DEEP - 1)) if known or self.sig(token)[1] and self.turns_back(i) else (False, UNKNOWN)
        if last:
            self.known[k] = worked
            self.note(worked)
            return worked
        quiet, trace, self.trace = self.quiet, self.trace, []
        self.quiet = quiet or not k[1]                                  # (without anything known it is looked at by itself)
        try:
            self.known[k] = self.go(i, [_copied(x) for x in args] if fine else args, deep + 1)
            if fine and _say(worked) != UNKNOWN:
                self.known[k] = worked
                self.note(worked)
        finally:
            self.quiet, self.traces[i] = quiet, self.trace
            self.trace = (trace + self.trace)[:400]
        return self.known[k]

    def read(self):
        """Goes through the methods that call something worth knowing, and those that call these."""
        self.quiet = False
        # (an object of another program is made by its name: WScript.Shell, for one. The name can be hidden, this call cannot)
        self.shell = any(self.ref(0x0A000000 | i) in _BY_NAME for i, (parent, name, _) in enumerate(self.members, 1) if parent & 7 == 1 and self.t.name(name).lower() in ('createobject', 'gettypefromprogid'))
        wanted = SINKS | LINKS | (LATE if self.shell or self.m.find('CreateShortcut'.encode('utf-16-le')) >= 0 else set())
        want = {0x0A000000 | i for i, (parent, name, _) in enumerate(self.members, 1) if parent & 7 < 2 and self._wanted(name) and self.ref(0x0A000000 | i) in wanted}
        if self.shell:                                                  # (C# calls a method that it knows by name only through a delegate)
            want |= {0x0A000000 | i for i, (parent, name, _) in enumerate(self.members, 1) if parent & 7 == 4 and self.t.name(name) == 'Invoke' and self.ref(0x0A000000 | i).startswith(_HANDED)}
        if not want and not self.native:
            return self
        self.at = self.places()
        self.starts = [x[0] for x in self.at]
        found = self._users(b'\x28\x6f\x73', want, MOST_METHODS)
        found.update(self._users(b'\x28', set(self.native), MOST_METHODS))
        takes = {0x06000000 | i for i in found if self._takes(i)}
        callers = self._users(b'\x28\x6f\x73', takes, MOST_METHODS) if takes else {}
        for i in sorted({**callers, **found}, key=self._size):          # (small ones first: a few huge ones must not use up the limit)
            if self.steps > MOST_STEPS:
                self.part = True
                break
            self.trace = []
            try:
                self.go(i, None, 0)
                self.loader()
                if self.turns_back(i):                                  # (a loop: worked out as well)
                    self.live = {}
                    self.work(i, None, 0, loose=True)
            except (Stop, Broken, struct.error, IndexError, KeyError, RecursionError, TypeError, ValueError, OverflowError):
                self.quiet = False
            finally:
                self.live = None
        self.undo({**callers, **found})
        return self

    def undo(self, seen):
        """Goes through the other methods that give a text to a decoding function of the program, only for what comes out of it."""
        if len(self.methods) > 60_000 or self.steps > MOST_STEPS or self.worked > MOST_WORK:
            return
        tools = {struct.pack('<I', 0x0A000000 | i) for i, (parent, name, _) in enumerate(self.members, 1) if parent & 7 == 1 and self.ref(0x0A000000 | i) in _UNDOES}
        them, forms = set(), {}
        for i, x in enumerate(self.methods, 1):
            if x[0] and len(them) < 50:
                if x[4] not in forms:
                    b = self.t.blob(x[4])
                    # a text (or an object) comes out, and one to three things go in, the first of them no object of the program
                    forms[x[4]] = len(b) > 3 and not b[0] & 0x10 and 1 <= b[1] <= 3 and b[2] in (0x0E, 0x1C) and b[3] in (0x0E, 0x1C, 0x1D, 0x08)
                if forms[x[4]]:
                    try:
                        o, end = self.body(i) or (0, 0)
                        if 10 < end - o < 1000 and (self.turns_back(i) or any(self.m.find(t, o, end) >= 0 for t in tools)):
                            them.add(0x06000000 | i)
                    except (Broken, struct.error, IndexError):
                        pass
        self.quiet, most = True, min(self.steps + 10_000, MOST_STEPS)  # (small methods come first: only large honest libraries need more)
        them |= {0x0A000000 | i for i, (parent, name, _) in enumerate(self.members, 1) if parent & 7 == 1 and self.ref(0x0A000000 | i) in ('strings.strreverse', 'convert.fromhexstring')}
        users = self._users(b'\x28\x6f', them, 300) if them else {}
        # two fixed texts joined only when it runs: a compiler does that itself, so somebody cut a text into pieces
        for _, m in zip(range(2000 if self.at else 0), _PAIR.finditer(self.m)):
            if len(users) < 300 and self.ref(struct.unpack('<I', m[1])[0]) == 'string.concat':
                users[self._in(m.start())] = True
        users.pop(0, None), users.pop(None, None)
        for i in sorted(set(users) - set(seen), key=self._size):
            if self.steps > most or self.worked > MOST_WORK:
                break
            try:
                self.go(i, None, 0)
            except (Stop, Broken, struct.error, IndexError, KeyError, RecursionError, TypeError, ValueError, OverflowError):
                pass
        self.quiet = False

    def turns_back(self, i):
        """Is there a loop in method i?"""
        if i not in self.loops:
            self.loops[i] = self._loops(i)
        return self.loops[i]

    def _loops(self, i):
        where = self.body(i)
        if not where or where[1] - where[0] > 4000:
            return False
        o, end = where
        while o < end:
            c = self.m[o]
            o += 1
            if c == 0xFE:
                c = 0x100 + self.m[o]
                o += 1
            if c not in _CODES:
                return False
            form = _CODES[c][0]
            if form in ('b', 'B') and _follows(self.m, o, form, c) < 0:
                return True
            o += _SIZE[form] + (4 * min(struct.unpack_from('<I', self.m, o)[0], 100_000) if form == 's' else 0)
        return False

    def said(self):
        """All texts in the program, one behind the other."""
        a, size = self.t.texts
        out, i, end = [], a + 1, a + min(size, MOST_TEXTS)
        while i < end:
            try:
                k, n = self.t._length(i)
            except IndexError:
                break
            if n > 4:
                out.append(bytes(self.m[k:k + min(n & ~1, 2 * MOST_TEXT)]).decode('utf-16-le', 'replace'))
            i = k + max(n, 1)
        return out + list(self.found)

    def _size(self, i):
        try:
            where = self.body(i)
        except (Broken, struct.error, IndexError):
            where = None
        return where[1] - where[0] if where else 0

    def _takes(self, i):
        try:
            return self.sig(0x06000000 | i)[0] > 0
        except (Broken, struct.error, IndexError, KeyError):
            return False

    def _wanted(self, name):
        return self.t.name(name).lower() in _SINK_NAMES


def read(m):
    """The Program in these bytes, gone through, or None when it is no .NET program or cannot be read."""
    try:
        return Program(m).read()
    except (Broken, struct.error, IndexError, KeyError, ValueError, RecursionError):
        return None
