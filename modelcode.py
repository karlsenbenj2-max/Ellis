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
READ_MAX, FOUND_MAX, CODE_MAX = 64 * MB, 200, 512 * 1024
H5 = b'\x89HDF\r\n\x1a\n'
_B64 = re.compile(rb'(?:[A-Za-z0-9+/]|\\n){40,700000}={0,2}')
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
TEMPLATES = {'jinja', 'jinja2', 'j2'}
TEMPLATE_FILES = {'tokenizer_config.json', 'chat_template.json', 'processor_config.json'}


def _find(data, what, start=0, end=READ_MAX):
    return data.find(what, start, end)


def _texts(code):
    """The names and texts in translated Python code."""
    out = []
    for m in _STRING.finditer(code):
        n = m[1][0] if m[1] else struct.unpack('<I', m[2])[0]
        at = m.start() + (2 if m[1] else 5)
        x = code[at:at + n] if n <= 65536 else b''
        if len(x) == n and re.fullmatch(rb'[\t\r\n\x20-\x7e]+', x):
            out.append(x.decode('ascii'))
        if len(out) >= 5000:
            break
    return out


def layers(data):
    """[(name, kind, [texts])] for each Lambda layer in the description of a Keras model whose function reaches outside the model, and
    how many such layers there are. The kinds are those of pickled.kind_of."""
    if not hasattr(data, 'find'):
        data = bytes(data[:READ_MAX])
    if _find(data, b'"Lambda"') < 0 and _find(data, b'__lambda__') < 0:
        return [], 0
    calls, number = [], 0
    for start in (b'"4w', b'"Yw'):                      # base64 of the mark that all translated code begins with
        at = _find(data, start)
        while at >= 0 and number < FOUND_MAX:
            m = _B64.match(bytes(data[at + 1:at + 1 + 700000]))
            at = _find(data, start, at + 3)
            if not m:
                continue
            text = m[0].replace(b'\\n', b'')
            try:
                code = base64.b64decode(text[:len(text) // 4 * 4])[:CODE_MAX]
            except (binascii.Error, ValueError):
                continue
            words = _texts(code)
            number += 1
            for kind, names in KINDS:
                if used := [x for x in dict.fromkeys(words) if x in names]:
                    calls.append((Name('.'.join(used[:3])), kind, [x for x in words if ' ' in x]))
                    break
    return calls, number


def _escape(text):
    """What leads out of Jinja, only inside {{ ... }} or {% ... %}: outside of them it is text like any other."""
    for n, m in enumerate(_ESCAPES.finditer(text)):
        before = text[max(m.start() - 4000, 0):m.start()]
        opened = max(before.rfind('{{'), before.rfind('{%'))
        if opened >= 0 and opened > max(before.rfind('}}'), before.rfind('%}'), before.rfind('#}')):
            return m[0]
        if n > 2000:
            break
    return ''


def template(data, name, ext):
    """The part of a template for a talk that leads out of Jinja, or ''."""
    name = name.replace('\\', '/').rpartition('/')[2].lower()
    if bytes(data[:4]) == b'GGUF':
        if not hasattr(data, 'find'):
            data = bytes(data[:READ_MAX])
        at = _find(data, b'tokenizer.chat_template')
        for _ in range(50):
            if at < 0:
                break
            key = at + 23
            while key < at + 80 and bytes(data[key:key + 1]) in (b'.', b'_') or bytes(data[key:key + 1]).isalnum():        # (more than one: ".tool_use")
                key += 1
            kind, size = struct.unpack('<IQ', bytes(data[key:key + 12]).ljust(12, b'\0'))
            if kind == 8 and size <= 4 * MB and (x := _escape(bytes(data[key + 12:key + 12 + size]).decode('utf-8', 'replace'))):
                return x
            at = _find(data, b'tokenizer.chat_template', at + 23)
        return ''
    if ext in TEMPLATES or name in TEMPLATE_FILES:
        return _escape(bytes(data[:16 * MB]).decode('utf-8', 'replace'))
    return ''
