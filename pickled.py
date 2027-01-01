# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What a "pickle" would call when a program loads it: saved Python objects, and with them most AI models (.pkl, .joblib, .pt,
.ckpt, the data.pkl in a PyTorch zip, arrays of objects in .npy).

A pickle is no list of values but a small program for a stack: "push this text, take that function, call it". Whoever loads
one runs it, so a model from the internet can start any command. Here the steps are only followed: texts, names and calls are
noted, nothing is imported, called or loaded, and Python's own pickle module is not used. Files are expected to be hostile:
every loop has a limit, and what was found before a broken place counts, because Python too gets as far as that place.
"""
import re
import struct
import zlib

MB = 1024 * 1024
STEPS_MAX = 3_000_000
TEXT_MAX = 256 * 1024           # of one text
CALLS_MAX = 200                 # of each kind, so that many harmless ones do not use up the room of the others
AFTER_BREAK = 64 * MB           # joblib puts the bytes of its arrays between the steps: from there on only names are looked for
NAMES = set('pkl pickle p pk dill sav joblib pt pth ckpt model bin dat'.split())

_LINE, _ONE, _TWO, _FOUR, _EIGHT = b'ILFgpPSV', b'Khq\x80\x82', b'M\x83', b'Jjr\x84', b'G\x95'
_LEN1, _LEN4, _LEN8 = b'U\x8c\x8aC', b'TX\x8bB', b'\x8d\x8e\x96'
_TEXT = b'SVUTX\x8c\x8d'
_BARE = b'(.012NQRabd}el]ost)u\x81\x85\x86\x87\x88\x89\x8f\x90\x91\x92\x93\x94\x97\x98'
_KNOWN = set(_LINE + _ONE + _TWO + _FOUR + _EIGHT + _LEN1 + _LEN4 + _LEN8 + _BARE + b'ci')

# (the module or object, its functions). A name can lead through others ("shutil" and "os.system" is the same function), so the
# last two parts of the whole name are compared.
_OS = 'system popen popen2 popen3 popen4 startfile execl execle execlp execlpe execv execve execvp execvpe spawnl spawnle ' \
      'spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe posix_spawn posix_spawnp'
RUNS = {**dict.fromkeys(('os', 'nt', 'posix'), _OS),
        'subprocess': 'Popen run call check_call check_output getoutput getstatusoutput', '_posixsubprocess': 'fork_exec',
        '_winapi': 'CreateProcess', 'pty': 'spawn', 'commands': 'getoutput getstatusoutput', 'spawn': 'spawn',
        'asyncio': 'create_subprocess_shell create_subprocess_exec', 'util': 'spawnv_passfds',
        'ctypes': 'CDLL WinDLL OleDLL PyDLL', 'cdll': 'LoadLibrary', 'windll': 'LoadLibrary'}
CODE = {**dict.fromkeys(('builtins', '__builtin__', '__builtins__'), 'eval exec execfile compile __import__'),
        'runpy': 'run_path run_module _run_code _run_module_code', 'importlib': 'import_module __import__', 'pkgutil': 'resolve_name',
        'code': 'interact InteractiveInterpreter InteractiveConsole', 'timeit': 'timeit repeat main', 'pdb': 'run runeval runcall',
        'bdb': 'Bdb', 'cProfile': 'run runctx', 'profile': 'run runctx', 'marshal': 'loads load', 'utils': 'runstring',
        'crackfortran': 'getlincoef _eval_length myeval', 'unsupported_tensor_ops': 'execWrapper', 'pip': 'main'}
FETCHES = {'request': 'urlopen urlretrieve', 'urllib': 'urlopen urlretrieve', 'urllib2': 'urlopen', 'requests': 'get post put request',
           'api': 'get post put request', 'httpx': 'get post put request', 'socket': 'create_connection socket', 'webbrowser': 'open open_new open_new_tab'}
CHANGES = {**dict.fromkeys(('os', 'nt', 'posix'), 'remove unlink rmdir removedirs rename replace chmod putenv'),
           'shutil': 'rmtree move copy copy2 copyfile copytree', **dict.fromkeys(('builtins', '__builtin__', 'io', '_io'), 'open')}
KINDS = [(k, {m: set(f.split()) for m, f in t.items()}) for k, t in (('runs', RUNS), ('code', CODE), ('fetches', FETCHES), ('changes', CHANGES))]
_REACH = {'getattr', 'attrgetter', 'methodcaller'}              # with one of these texts they lead to such a function as well
_REACHED = {'system', 'popen', 'Popen', 'exec', 'eval', '__globals__', '__builtins__', '__subclasses__', '__import__', 'startfile'}
_MARK, _OTHER = object(), object()


class Name(str):
    """A function or class that the pickle asks for: "os.system"."""


def kind_of(name):
    """'runs' (a program), 'code' (Python code), 'fetches', 'changes' (files) or ''."""
    parts = name.split('.')
    for kind, table in KINDS:
        for i in range(1, len(parts)):              # "os.system.__call__" is "os.system" too
            if parts[i] in table.get(parts[i - 1], ()):
                return kind
    return ''


def _flat(x, out, depth=0, seen=None):
    """The texts and names in the arguments of a call, also of calls within it. Each list is looked at once: a few bytes can
    make lists of lists of lists that name the same one sixty times each."""
    seen = set() if seen is None else seen
    if len(out) >= 60 or depth > 12 or id(x) in seen:
        return
    if isinstance(x, (str, bytes)):
        out.append(x)
    elif isinstance(x, (tuple, list)):
        seen.add(id(x))
        for y in x[:60]:
            _flat(y, out, depth + 1, seen)


def _room(calls, kind):
    return sum(1 for x in calls if x[1] == kind) < CALLS_MAX


def _made(x):
    """Is this what a call gives back? (Python saves the name of a function as plain text, always.)"""
    return type(x) is tuple and len(x) == 2 and isinstance(x[0], Name)


class Walk:
    """Follows one pickle, or several in a row. names: all that is asked for; calls: [(name, its kind, texts)]; whole: did it
    come to an end the ordinary way; steps: how many were followed."""

    def __init__(self, data, start=0, stop=None):
        self.data, self.at, self.names, self.calls = data, start, set(), []
        self.whole, self.steps, self.count, self.stop = False, 0, 0, stop or (lambda: False)
        n = len(data)
        while self.at < n and self.steps < STEPS_MAX:
            if self.count and not (data[self.at] == 0x80 and 2 <= data[min(self.at + 1, n - 1)] <= 5):
                break                               # (only a pickle that says its version can follow another)
            try:
                self.whole = self._one()
            except (IndexError, struct.error, ValueError, KeyError, TypeError):
                self.whole = False
            if not self.whole:
                break
            self.count += 1

    def _name(self, module, name):
        x = Name(f'{module}.{name}'[:200])
        if len(self.names) < 5000:
            self.names.add(x)
        return x

    def _call(self, f, args):
        if isinstance(f, Name):
            kind = kind_of(f)
            texts = []
            if not kind and f.rpartition('.')[2] in _REACH:
                _flat(args, texts)
                if any(p in _REACHED for t in texts if type(t) is str for p in t.split('.')) or \
                        isinstance(args, tuple) and len(args) > 1 and _made(args[1]):
                    kind = 'code'
            if kind and _room(self.calls, kind):
                texts = []
                _flat(args, texts)
                self.calls.append((f, kind, texts))
        return (f, args)                            # so that an outer call shows the texts of an inner one

    def _one(self):
        d, at, n, memo = self.data, self.at, len(self.data), {}
        stack = []
        push, pop = stack.append, stack.pop

        def cut():
            """What lies above the last mark, taken off together with it."""
            for i in range(len(stack) - 1, -1, -1):
                if stack[i] is _MARK:
                    got = stack[i + 1:]
                    del stack[i:]
                    return got
            raise ValueError

        def line(at):
            end = d.find(b'\n', at, at + 4 * MB)
            if end < 0:
                raise ValueError
            return bytes(d[at:end]), end + 1

        while at < n:
            self.steps += 1
            if self.steps >= STEPS_MAX or not self.steps & 0xFFFF and self.stop():
                break
            self.at = at
            op = d[at]
            at += 1
            if op in _LEN1 or op in _LEN4 or op in _LEN8:
                size, w = (d[at], 1) if op in _LEN1 else (struct.unpack_from('<I', d, at)[0], 4) if op in _LEN4 else \
                    (struct.unpack_from('<Q', d, at)[0], 8)
                at += w
                if at + size > n:
                    raise ValueError
                raw = bytes(d[at:at + min(size, TEXT_MAX)]) if op not in b'\x8a\x8b' else None
                push(_OTHER if raw is None else raw.decode('utf-8', 'replace') if op in _TEXT else raw)
                at += size
            elif op in _ONE:
                x = d[at]
                at += 1
                if op == 0x71:                      # q
                    memo[x] = stack[-1]
                elif op == 0x68:                    # h
                    push(memo.get(x, _OTHER))
                elif op != 0x80:
                    push(_OTHER)
            elif op == 0x94:
                memo[len(memo)] = stack[-1]
            elif op == 0x28:                        # (
                push(_MARK)
            elif op == 0x4A or op == 0x4D or op == 0x47 or op == 0x83 or op == 0x84:       # J M G and the numbered classes
                at += 2 if op in _TWO else 8 if op == 0x47 else 4
                push(_OTHER)
            elif op == 0x95:                        # (only says how long the next stretch is)
                at += 8
            elif op == 0x6A or op == 0x72:          # j r
                x = struct.unpack_from('<I', d, at)[0]
                at += 4
                if op == 0x6A:
                    push(memo.get(x, _OTHER))
                else:
                    memo[x] = stack[-1]
            elif op in b'ci':
                a, at = line(at)
                b, at = line(at)
                f = self._name(a.decode('utf-8', 'replace'), b.decode('utf-8', 'replace'))
                push(f if op == 0x63 else self._call(f, tuple(cut())))
            elif op == 0x93:
                name, module = pop(), pop()
                if isinstance(name, str) and isinstance(module, str):
                    push(self._name(module, name))
                else:
                    push(self._name('?', '?'))
                    if (_made(name) or _made(module)) and _room(self.calls, 'code'):
                        self.calls.append((Name('a function whose name is only put together while loading'), 'code', []))
            elif op == 0x52:                        # R
                args, f = pop(), pop()
                push(self._call(f, args))
            elif op == 0x81 or op == 0x92:          # makes an object of a class
                if op == 0x92:
                    pop()
                args, f = pop(), pop()
                push(self._call(f, args))
            elif op == 0x6F:                        # o
                x = cut()
                push(self._call(x[0], tuple(x[1:])))
            elif op == 0x62:                        # b
                pop()
            elif op in b'\x85\x86\x87':
                k = op - 0x84
                if len(stack) < k:
                    raise ValueError
                x = tuple(stack[-k:])
                del stack[-k:]
                push(x)
            elif op == 0x29:                        # )
                push(())
            elif op == 0x5D:                        # ]
                push([])
            elif op == 0x74 or op == 0x6C:          # t l
                x = cut()
                push(tuple(x) if op == 0x74 else x)
            elif op == 0x61 or op == 0x65:          # a e
                x = [pop()] if op == 0x61 else cut()
                if isinstance(stack[-1], list) and len(stack[-1]) < 1000:
                    stack[-1].extend(x[:1000])
            elif op == 0x73:                        # s
                pop()
                pop()
            elif op == 0x75 or op == 0x90 or op == 0x31:    # u, items of a set, 1
                cut()
            elif op == 0x64 or op == 0x91:          # d, a set that stays as it is
                cut()
                push(_OTHER)
            elif op == 0x30:                        # 0
                pop()
            elif op == 0x32:                        # 2
                push(stack[-1])
            elif op == 0x51:                        # Q
                pop()
                push(_OTHER)
            elif op == 0x2E:                        # .
                self.at = at
                return True
            elif op in _LINE:
                x, at = line(at)
                if op == 0x70:                      # p
                    memo[int(x)] = stack[-1]
                elif op == 0x67:                    # g
                    push(memo.get(int(x), _OTHER))
                elif op == 0x53:                    # S
                    push(x.strip()[1:-1].decode('unicode_escape', 'replace')[:TEXT_MAX])
                elif op == 0x56:                    # V
                    push(x.decode('raw_unicode_escape', 'replace')[:TEXT_MAX])
                else:
                    push(_OTHER)
            elif op == 0x98:
                pass
            elif op in _KNOWN:                      # N, the two truths, an empty dict or set, a buffer
                push(_OTHER)
            else:
                raise ValueError
        return False


_MODULES = b'|'.join(re.escape(m.encode()) for m in sorted({m for k, t in KINDS[:2] for m in t} - {'util', 'utils', 'spawn', 'code', 'cdll', 'windll', 'profile'}))
_LATER = re.compile(rb'c((?:[\w.]{1,60}\.)?(?:' + _MODULES + rb'))\n([\w.]{2,40})\n|'
                    rb'(?:\x8c.|X.\0\0\0)((?:[\w.]{1,60}\.)?(?:' + _MODULES + rb'))(?:\x94|q.|r.{4})?(?:\x8c.|X.\0\0\0)([\w.]{2,40})(?:\x94|q.|r.{4})?\x93', re.S)


def later(data, at):
    """[(name, kind, texts)] behind a place where the steps can no longer be followed."""
    part = bytes(data[at:at + AFTER_BREAK])
    out = []
    for m in _LATER.finditer(part):
        a, b = (x.decode('latin1') for x in m.groups() if x is not None)
        kind = kind_of(f'{a}.{b}')
        if kind and _room(out, kind):
            near = part[m.end():m.end() + 4096]
            out.append((Name(f'{a}.{b}'), kind, [x.decode('latin1') for x in re.findall(rb'[\x20-\x7e\t]{6,}', near)[:8]]))
    return out


def start(data, ext):
    """Where the pickle in this file begins, or None. Also (a second value) what to read, when that is not the file itself."""
    h = bytes(data[:12])
    if h[:6] == b'\x93NUMPY' and len(h) == 12:
        size, at = (struct.unpack_from('<H', h, 8)[0], 10) if h[6] == 1 else (struct.unpack_from('<I', h, 8)[0], 12)
        return (at + size, data) if size < MB and re.search(rb"'descr':[^}]{0,2000}'\|O", bytes(data[at:at + size])) else (None, data)
    if h[:1] == b'\x80' and h[1:2] and 2 <= h[1] <= 5 and h[2:3] and h[2] in _KNOWN:
        return 0, data
    if ext in NAMES and h[:1] == b'x' and h[1:2] and (h[0] << 8 | h[1]) % 31 == 0:         # joblib, packed with zlib
        try:
            data = zlib.decompressobj().decompress(bytes(data[:64 * MB]), 128 * MB)
        except zlib.error:
            return None, data
        h = data[:12]
        if h[:1] == b'\x80':
            return 0, data
    if ext in NAMES and h[:1] and h[0] in b'c(]}iVSl)':            # the first two versions are text and say nothing at the start
        return 0, data
    return None, data
