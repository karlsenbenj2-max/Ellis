# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Code that AI models carry outside of saved Python objects (for those see pickled.py): nothing is loaded and nothing is run.

- A model made with Keras (.keras, .h5) can have a "Lambda" layer: a small Python function, translated and stored as text in the
  description of the model. Loading the model runs it. Most only change some numbers, so the names it uses decide.
- A language model brings a template that turns a talk into text for the model (in .gguf, tokenizer_config.json or a .jinja file).
  Programs fill it in with Jinja. A template that asks for the inner names of Python objects does so to get out of Jinja and run code.
"""
import base64
import binascii
import re
import struct

from pickled import Name

MB = 1024 * 1024
CODE_MAX, TEMPLATE_MAX = 512 * 1024, 4 * MB
H5 = b'\x89HDF\r\n\x1a\n'
_B64 = re.compile(rb'"([4Y]w(?:[A-Za-z0-9+/]|\\n){38,700000}={0,2})')    # (the mark that all translated code begins with, as base64)
# how Python saves a text in translated code: its kind (with 0x80 on top when it is used again), its length
_STRING = re.compile(rb'(?=[zZ\xda\xfa]([\x01-\xff])|[aAut\xe1\xc1\xf5\xf4](....))', re.S)
_RUNS = {'system', 'popen', 'Popen', 'subprocess', 'startfile', 'check_output', 'check_call', 'getoutput', 'CreateProcess', 'CDLL', 'WinDLL', 'LoadLibrary'}
_CODE = {'exec', 'eval', 'execfile', '__import__', 'import_module', 'marshal', 'b64decode', '__subclasses__', '__globals__', '__builtins__'}
_FETCHES = {'urlopen', 'urlretrieve', 'urllib', 'requests', 'httpx', 'socket'}
_CHANGES = {'unlink', 'rmtree', 'open', 'write_bytes', 'write_text'}
KINDS = (('runs', _RUNS), ('code', _CODE), ('fetches', _FETCHES), ('changes', _CHANGES))
_INNER = r'__(?:subclasses|globals|builtins|import|mro|bases|base|loader|getattribute|code|closure)__'
# {{ x.__init__.__globals__ ... }}, also with the underscores written as numbers or the name put together: x|attr("\x5f\x5f" ~ "globals" ...)
_ESCAPES = re.compile(_INNER + r'|\|\s{0,5}attr\s{0,3}\(\s{0,3}\\{0,2}["\'](?:_|\\{1,2}x5f|\\{1,2}u005f)')
_STEP = re.compile(r'(\{\{|\{%)|(\}\}|%\}|#\})|(?:' + _ESCAPES.pattern + ')')
TEMPLATES = {'jinja', 'jinja2', 'j2'}
TEMPLATE_FILES = {'tokenizer_config.json', 'chat_template.json', 'processor_config.json'}


_NAMES = frozenset().union(*(x[1] for x in KINDS))


def _texts(code):
    """The names and texts in translated Python code that matter here: those of KINDS, and texts with a blank in them."""
    out, spoken = [], 0
    for m in _STRING.finditer(code):
        n = m[1][0] if m[1] else struct.unpack('<I', m[2])[0]
        at = m.start() + (2 if m[1] else 5)
        x = code[at:at + n] if n <= 65536 else b''
        if len(x) == n and re.fullmatch(rb'[\t\r\n\x20-\x7e]+', x):
            x = x.decode('ascii')
            if x in _NAMES:
                out.append(x)
            elif ' ' in x and spoken < 5000:
                out.append(x)
                spoken += 1
    return out


def layers(data):
    """[(name, kind, [texts])] for each Lambda layer in the description of a Keras model whose function reaches outside the model, and
    how many such layers there are. The kinds are those of pickled.kind_of."""
    if not hasattr(data, 'find'):
        data = bytes(data)
    if data.find(b'"Lambda"') < 0 and data.find(b'__lambda__') < 0:
        return [], 0
    calls, number, have = [], 0, dict.fromkeys(x[0] for x in KINDS)
    for m in _B64.finditer(data):
        text = m[1].replace(b'\\n', b'')
        try:
            code = base64.b64decode(text[:len(text) // 4 * 4])[:CODE_MAX]
        except (binascii.Error, ValueError):
            continue
        words = _texts(code)
        number += 1
        for kind, names in KINDS:
            if used := [x for x in dict.fromkeys(words) if x in names]:
                have[kind] = (have[kind] or 0) + 1
                if have[kind] <= 200:                   # (of each kind: many milder ones do not use up the room of the others)
                    calls.append((Name('.'.join(used[:3])), kind, [x for x in words if ' ' in x]))
                break
    return calls, number


def _escape(text):
    """What leads out of Jinja, only inside {{ ... }} or {% ... %}: outside of them it is text like any other."""
    inside = False
    for m in _STEP.finditer(text):
        if m[1] or m[2]:
            inside = bool(m[1])
        elif inside:
            return m[0]
    return ''


def template(data, name, ext):
    """The part of a template for a talk that leads out of Jinja, or ''."""
    name = name.replace('\\', '/').rpartition('/')[2].lower()
    if bytes(data[:4]) == b'GGUF':
        if not hasattr(data, 'find'):
            data = bytes(data)
        at, left = data.find(b'tokenizer.chat_template'), 16 * TEMPLATE_MAX
        while at >= 0 and left > 0:
            key = at + 23
            size, = struct.unpack('<Q', bytes(data[max(at - 8, 0):at]).rjust(8, b'\0'))           # how long the name is (".tool_use" can follow)
            if 23 <= size <= 65535:
                key = at + size
            else:
                while key < at + 80 and bytes(data[key:key + 1]) in (b'.', b'_') or bytes(data[key:key + 1]).isalnum():
                    key += 1
            kind, size = struct.unpack('<IQ', bytes(data[key:key + 12]).ljust(12, b'\0'))
            if kind == 8:
                text = bytes(data[key + 12:key + 12 + min(size, TEMPLATE_MAX)])
                left -= len(text) + 100
                if x := _escape(text.decode('utf-8', 'replace')):
                    return x
            at = data.find(b'tokenizer.chat_template', at + 23)
        return ''
    if ext in TEMPLATES or name in TEMPLATE_FILES:
        return _escape(bytes(data[:16 * MB]).decode('utf-8', 'replace'))
    return ''
