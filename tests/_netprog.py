# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Puts small .NET programs together in memory, for tests of netcode.py. They are only read, never written to a disk or started
(they name no assembly for their calls, so Windows could not start them either).

A program is {method: [statement, ...]}. A statement or a value is
    'text', 7                                   a text, a number
    ('c', 'Type.Method', value, ...)            a call; ('m', ...) the same on an object (the first value); a name with ! gives nothing
                                                back, one with [] is given bytes
    ('n', 'Type', value, ...)                   a new object
    ('f', 'Type.Field')                         a field of Windows' own types
    ('o', 'method', value, ...)                 a call of a method of the program
    ('p', 'Function', value, ...)               a call of a function of Windows (DllImport)
    ('a', 0)                                    what the method was given
    ('set', 'name', value), ('get', 'name')     a field of the program
    ('let', 0, value), ('var', 0)               a variable of the method
    ('row', value, ...)                         an array
    ('if', value, value)                        one of two values, as "x ? a : b" makes it
    ('return', value)
    ('new', 'Byte', value)                      an array for so many numbers
    ('data', 'Byte', b'...')                    an array of numbers that the compiler has put into the file
    ('delegate', 'Func`2', 'method')            a method of the program, handed on
    ('code', item, ...)                         instructions as they stand (bytes), with values between them, ('at', 'x') for a place and
                                                ('go', 0x3F, 'x') for a jump to it (the long form); it leaves nothing on the stack
A name of a call that ends in # is given a letter last, not a number.
'~~' in a text or a name is left out: it splits telling words, so that no antivirus takes the tests for what they describe."""
import struct


def _packed(n):
    return bytes([n]) if n < 0x80 else struct.pack('>H', n | 0x8000) if n < 0x4000 else struct.pack('>I', n | 0xC0000000)


class _Heap:
    def __init__(self, make):
        self.data, self.at, self.make = bytearray(b'\0'), {}, make

    def __call__(self, x):
        if x not in self.at:
            self.at[x] = len(self.data)
            self.data += self.make(x)
        return self.at[x]


def _args(x, k=1):
    """How many arguments a method of the program is given: the highest that it asks for."""
    if isinstance(x, tuple) and x:
        return x[1] + 1 if x[0] == 'a' else max([_args(y) for y in x] + [0])
    return max([_args(y) for y in x] + [0]) if isinstance(x, list) else 0


def program(methods, dll=False, strings=(), files=()):
    """The bytes of a .NET program with these methods, and with these files in it: [(name, bytes)]."""
    names = _Heap(lambda x: x.encode() + b'\0')
    texts = _Heap(lambda x: _packed(2 * len(x) + 1) + x.encode('utf-16-le') + b'\0')
    blobs = _Heap(lambda x: _packed(len(x)) + x)
    types, members, natives, fields, made, consts = {}, {}, {}, {}, {}, {}
    own = {n: i for i, n in enumerate(methods, 1)}
    takes = {n: _args(body) for n, body in methods.items()}
    gives = {n: any(isinstance(s, tuple) and s[0] == 'return' for s in body) for n, body in methods.items()}

    def member(name, sig):
        letter, (kind, _, what) = '#' in name, name.replace('~~', '').replace('#', '').partition('.')
        t = types.setdefault(kind, len(types) + 1) << 3 | 1
        if '`' in kind:                                                 # (a type made out of others: Func<string, string>)
            t = made.setdefault(t >> 3, len(made) + 1) << 3 | 4
        return members.setdefault((t, what, sig[:-1] + b'\x03' if letter else sig), len(members) + 1)

    def method_sig(n, back, this=False):
        return bytes([0x20 if this else 0, n]) + (b'\x1c' if back else b'\x01') + b'\x1c' * n

    def tok(kind, i):
        return struct.pack('<I', kind << 24 | i)

    def value(x):
        """(instructions, does it leave something on the stack?)"""
        if isinstance(x, str):
            return b'\x72' + tok(0x70, texts(x.replace('~~', ''))), True
        if isinstance(x, int):
            return b'\x20' + struct.pack('<i', x if x < 1 << 31 else x - (1 << 32)), True
        kind, name, *rest = x if len(x) > 1 else (*x, None)
        if kind == 'row':
            items = x[1:]
            return b'\x20' + struct.pack('<i', len(items)) + b'\x8d' + tok(1, 1) + b''.join(
                b'\x25\x20' + struct.pack('<i', i) + value(y)[0] + b'\xa2' for i, y in enumerate(items)), True
        if kind == 'if':
            a, b = value(name)[0], value(rest[0])[0]
            return b'\x16\x2d' + bytes([len(b) + 2]) + b + b'\x2b' + bytes([len(a)]) + a, True
        if kind == 'new':
            return value(rest[0])[0] + b'\x8d' + tok(1, types.setdefault(name, len(types) + 1)), True
        if kind == 'data':
            field = fields.setdefault('data of ' + str(len(consts)), len(fields) + 1)
            consts[field] = rest[0]
            wide = {'Byte': 1, 'Char': 2, 'Int32': 4}[name]
            return (value(('new', name, len(rest[0]) // wide))[0] + b'\x25\xd0' + tok(4, field) + b'\x28'
                    + tok(10, member('RuntimeHelpers.InitializeArray', method_sig(2, False)))), True
        if kind == 'delegate':
            return b'\x14\xfe\x06' + tok(6, own[rest[0]]) + b'\x73' + tok(10, member(name + '..ctor', method_sig(2, False, True))), True
        if kind == 'code':
            out, places, jumps = b'', {}, []
            for y in x[1:]:
                if isinstance(y, tuple) and y[0] == 'at':
                    places[y[1]] = len(out)
                elif isinstance(y, tuple) and y[0] == 'go':
                    jumps.append((len(out) + 1, y[2]))
                    out += bytes([y[1]]) + b'\0' * 4
                else:
                    out += y if isinstance(y, bytes) else value(y)[0]
            for at, where in jumps:
                out = out[:at] + struct.pack('<i', places[where] - at - 4) + out[at + 4:]
            return out, False
        if kind == 'a':
            return bytes([0x0E, name]), True
        if kind == 'var':
            return bytes([0x11, name]), True
        if kind == 'let':
            return value(rest[0])[0] + bytes([0x13, name]), False
        if kind == 'set':
            return value(rest[0])[0] + b'\x80' + tok(4, fields.setdefault(name, len(fields) + 1)), False
        if kind == 'get':
            return b'\x7e' + tok(4, fields.setdefault(name, len(fields) + 1)), True
        if kind == 'f':
            return b'\x7e' + tok(10, member(name, b'\x06\x1c')), True
        if kind == 'return':
            return value(name)[0] + b'\x2a', False
        code = b''.join(value(y)[0] for y in rest)
        back, name = not name.endswith('!'), name.rstrip('!')
        if name.endswith('[]'):
            return code + b'\x28' + tok(10, member(name[:-2], b'\0\x01\x1c\x1d\x05')), True
        if kind == 'c':
            return code + b'\x28' + tok(10, member(name, method_sig(len(rest), back))), back
        if kind == 'm':
            return code + b'\x6f' + tok(10, member(name, method_sig(len(rest) - 1, back, True))), back
        if kind == 'n':
            return code + b'\x73' + tok(10, member(name + '..ctor', method_sig(len(rest), False, True))), True
        if kind == 'o':
            return code + b'\x28' + tok(6, own[name]), gives[name]
        if kind == 'p':
            i = natives.setdefault((name.replace('~~', ''), len(rest)), len(own) + len(natives) + 1)
            return code + b'\x28' + tok(6, i), True
        raise ValueError(kind)

    bodies = []
    for body in methods.values():
        code = b''
        for s in body:
            c, back = value(s)
            code += c + (b'\x26' if back else b'')
        code += b'\x2a'
        bodies.append(struct.pack('<HHII', 0x3013, 8, len(code), 0) + code + b'\0' * (-len(code) % 4))
    for x in strings:
        texts(x.replace('~~', ''))

    # one section: the .NET header, the methods, the tables. Read at 0x200 of the file, at 0x2000 in memory
    where, blob = [], bytearray(72)
    for b in bodies:
        where.append(0x2000 + len(blob))
        blob += b
    at_data = {}
    for field, x in consts.items():
        at_data[field] = 0x2000 + len(blob)
        blob += x + b'\0' * (-len(x) % 4)
    s, rows = names, {}
    rows[0] = [struct.pack('<HHHHH', 0, s('sample.exe'), 0, 0, 0)]
    rows[1] = [struct.pack('<HHH', 0, s(t), s('System')) for t in types]
    rows[2] = [struct.pack('<IHHHHH', 0, s('<Module>'), 0, 0, 1, 1), struct.pack('<IHHHHH', 1, s('Program'), 0, 0, 1, 1)]
    rows[4] = [struct.pack('<HHH', 0x10, s(f), blobs(b'\x06\x1c')) for f in fields]
    rows[6] = [struct.pack('<IHHHHH', rva, 0, 0x10, s(n), blobs(method_sig(takes[n], gives[n])), 1) for n, rva in zip(own, where)]
    rows[6] += [struct.pack('<IHHHHH', 0, 0, 0x2010, s(n), blobs(method_sig(k, True)), 1) for n, k in natives]
    rows[10] = [struct.pack('<HHH', t, s(n), blobs(sig)) for t, n, sig in members]
    rows[0x1B] = [struct.pack('<H', blobs(b'\x15\x12' + _packed(t << 2 | 1) + b'\x01\x1c')) for t in made]
    rows[0x1A] = [struct.pack('<H', s('kernel32.dll'))]
    rows[0x1C] = [struct.pack('<HHHH', 0, i << 1 | 1, s(n), 1) for (n, _), i in natives.items()]
    rows[0x1D] = [struct.pack('<IH', rva, field) for field, rva in sorted(at_data.items())]
    kept, held = b'', 0x2000 + len(blob)
    for n, x in files:
        rows.setdefault(0x28, []).append(struct.pack('<IIHH', len(kept), 1, s(n), 0))
        kept += struct.pack('<I', len(x)) + x
    blob += kept + b'\0' * (-len(kept) % 4)
    rows = {t: x for t, x in rows.items() if x}
    tables = struct.pack('<IBBBBQQ', 0, 2, 0, 0, 1, sum(1 << t for t in rows), 0) + b''.join(struct.pack('<I', len(rows[t])) for t in sorted(rows)) + b''.join(
        b''.join(rows[t]) for t in sorted(rows))
    parts = [(b'#~', tables), (b'#Strings', bytes(names.data)), (b'#US', bytes(texts.data)), (b'#Blob', bytes(blobs.data))]
    parts = [(n, x + b'\0' * (-len(x) % 4)) for n, x in parts]
    head = struct.pack('<IHHII', 0x424A5342, 1, 1, 0, 12) + b'v4.0.30319\0\0' + struct.pack('<HH', 0, len(parts))
    at = len(head) + sum(8 + len(n) // 4 * 4 + 4 for n, _ in parts)
    body = b''
    for n, x in parts:
        head += struct.pack('<II', at + len(body), len(x)) + n + b'\0' * (4 - len(n) % 4)
        body += x
    meta = 0x2000 + len(blob)
    blob += head + body
    blob[:72] = struct.pack('<IHHIIII', 72, 2, 5, meta, len(head) + len(body), 1, 0x06000001) + struct.pack('<II', held, len(kept)) + b'\0' * 40
    raw = bytes(blob) + b'\0' * (-len(blob) % 512)
    dirs = [(0, 0)] * 16
    dirs[14] = 0x2000, 72
    opt = struct.pack('<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII', 0x10B, 8, 0, len(raw), 0, 0, 0x2000, 0x2000, 0, 0x400000, 0x2000, 512, 4, 0, 0, 0, 4, 0, 0, 0x2000 + len(raw), 512, 0, 3, 0x8540,
                      1 << 20, 4096, 1 << 20, 4096, 0, 16) + b''.join(struct.pack('<II', *d) for d in dirs)
    pe = b'PE\0\0' + struct.pack('<HHIIIHH', 0x14C, 1, 0x65000000, 0, 0, len(opt), 0x2102 if dll else 0x102) + opt
    pe += struct.pack('<8sIIIIIIHHI', b'.text', len(raw), 0x2000, len(raw), 512, 0, 0, 0, 0, 0x60000020)
    return (b'MZ' + b'\0' * 58 + struct.pack('<I', 128) + b'\0' * 64 + pe).ljust(512, b'\0') + raw
