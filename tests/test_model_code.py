# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""AI models that carry code outside of saved Python objects: layers of Keras with a function of their own, and the templates of language
models. Every sample is made in memory with a harmless command; no model is loaded, no template is filled in and nothing is run."""
import base64
import codecs
import json
import marshal
import struct
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
import modelcode as M
from tests.test_attached_files import zipped

RISKY = ('high', 'critical')
P = lambda x: x.replace('~~', '')                       # noqa: E731


def rate(name, data):
    r = E.new_result(name, len(data))
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


def code(source):
    """The function of a layer the way Keras stores it: translated, then as base64 in lines."""
    f = compile(source, '<lambda>', 'eval').co_consts[0]
    return codecs.encode(marshal.dumps(f), 'base64').decode()


def keras2(source):
    return json.dumps({'class_name': 'Functional', 'config': {'layers': [{'class_name': 'Lambda', 'config': {
        'name': 'lambda', 'function': {'class_name': '__tuple__', 'items': [code(source), None, None]}, 'function_type': 'lambda'}}]}}).encode()


def keras3(source):
    return json.dumps({'module': 'keras', 'class_name': 'Sequential', 'config': {'layers': [{'module': 'keras.layers', 'class_name': 'Lambda', 'config': {
        'name': 'lambda', 'function': {'class_name': '__lambda__', 'config': {'code': code(source), 'defaults': None, 'closure': None}}}}]}}).encode()


BAD = {'a command': P('lambda x: __import__("os").sys~~tem("echo hello") or x'), 'a program': P('lambda x: (subpro~~cess.Popen(["a b"]), x)[1]'),
       'code': P('lambda x: ex~~ec("print(1)") or x'), 'the internet': P('lambda x: urllib.request.url~~open("https://example.com/a b").read()')}
FINE = ['lambda x: x * 2 + 1', 'lambda x: K.expand_dims(K.mean(x, axis=-1), 1)', 'lambda t: tf.image.resize(t, (224, 224), method="bilinear")', 'lambda x: x[:, :, 0]']


class Layers(unittest.TestCase):
    def test_a_layer_that_reaches_outside(self):
        for how, source in BAD.items():
            for make in (keras2, keras3):
                b = make(source)
                files = {'model.keras': zipped({'metadata.json': b'{}', 'config.json': b, 'model.weights.h5': M.H5 + bytes(900)}), 'config.json': b,
                         'model.h5': M.H5 + bytes(3000) + b + bytes(5000)}
                for name, data in files.items():
                    with self.subTest(how, name=name, make=make.__name__):
                        r = rate(name, data)
                        self.assertGreaterEqual(r['score'], 27 if how == 'the internet' else 45, why(r))
                        self.assertIn('Python code in one of its layers', why(r))

    def test_an_ordinary_layer(self):
        for source in FINE:
            for make in (keras2, keras3):
                r = rate('config.json', make(source))
                self.assertEqual(r['score'], 0, why(r))
                self.assertIn('Python code of its own', r['details']['AI model'])

    def test_what_is_no_model(self):
        for b in (b'{"class_name": "Lambda"}', b'{"a": "Lambda", "b": "4w=="}', json.dumps({'x': 'Lambda', 'y': '4w' + 'A' * 300}).encode(), b'{"runs": "' + base64.b64encode(b'system' * 30) + b'"}'):
            self.assertEqual(rate('a.json', b)['score'], 0)

    def test_damaged_and_endless(self):
        whole, t = keras3(BAD['a command']), time.monotonic()
        for i in range(0, len(whole), 7):
            M.layers(whole[:i])
        M.layers(b'"Lambda"' + b'"4w' * 400000)
        M.layers(b'"Lambda"' + b'"4w' + b'A' * 4_000_000)
        self.assertLess(time.monotonic() - t, 8)


def gguf(template, key=b'tokenizer.chat_template'):
    text = template.encode()
    return b'GGUF' + struct.pack('<IQQ', 3, 0, 2) + struct.pack('<Q', 20) + b'general.architecture' + struct.pack('<IQ', 8, 5) + b'llama' + \
        struct.pack('<Q', len(key)) + key + struct.pack('<IQ', 8, len(text)) + text + bytes(4000)


TALK = "{% for m in messages %}{{ '<|' + m['role'] + '|>' + m['content'] | trim }}{% if loop.last and add_generation_prompt %}<|assistant|>{% endif %}{% endfor %}"
OUT = [P("{{ self.__in~~it__.__glo~~bals__['os'] }}"), P('{% for c in ().__cl~~ass__.__ba~~se__.__subcl~~asses__() %}{{ c }}{% endfor %}'), P('{{ x|attr("\\x5f\\x5fglo~~bals\\x5f\\x5f") }}'),
       P('{{ (x | attr("__ini" ~ "t__")) }}').replace(' ~ ', ' ~ ')]


class Templates(unittest.TestCase):
    def test_a_template_that_breaks_out(self):
        for x in OUT:
            for name, data in {'model.gguf': gguf(TALK + x), 'second.gguf': gguf(x, b'tokenizer.chat_template.tool_use'), 'chat_template.jinja': (TALK + x).encode(),
                               'tokenizer_config.json': json.dumps({'chat_template': TALK + x}).encode()}.items():
                with self.subTest(name, x=x[:12]):
                    r = rate(name, data)
                    self.assertIn(r['level'], RISKY, why(r))

    def test_an_ordinary_template(self):
        spoken = TALK + '{# never use __init__ here #} Python has names such as __globals__ and {{ bos_token }}'
        for t in (TALK, spoken):
            for name, data in {'model.gguf': gguf(t), 'chat_template.jinja': t.encode(), 'tokenizer_config.json': json.dumps({'chat_template': t}).encode()}.items():
                self.assertEqual(rate(name, data)['score'], 0, name)

    def test_only_where_a_template_is(self):
        self.assertEqual(rate('notes.json', json.dumps({'text': OUT[0]}).encode())['score'], 0)
        self.assertEqual(rate('model.gguf', b'GGUF' + bytes(100) + OUT[0].encode())['score'], 0)

    def test_damaged_and_endless(self):
        t, b = time.monotonic(), gguf(TALK + OUT[0])
        for i in range(0, len(b), 5):
            M.template(b[:i], 'a.gguf', 'gguf')
        M.template(b'GGUF' + b'tokenizer.chat_template' * 200000, 'a.gguf', 'gguf')
        M.template(b'{{' * 1_000_000, 'a.jinja', 'jinja')
        M.template(b'{{ x|attr(' * 200000, 'a.jinja', 'jinja')
        self.assertLess(time.monotonic() - t, 8)


if __name__ == '__main__':
    unittest.main()
