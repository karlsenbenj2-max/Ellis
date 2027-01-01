# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The speed caches of locked.py keep no passwords, salts or keys of a script after it has been read."""
import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env  # noqa: E402,F401
import locked as L  # noqa: E402


class NothingKept(unittest.TestCase):
    def test_word_and_salt_are_let_go(self):
        word, salt = bytes(bytearray(b'a word of its own')), bytes(bytearray(b'0123456789' * 1000))
        before = sys.getrefcount(word), sys.getrefcount(salt)
        first = L._pbkdf2('sha256', word, salt, 1000), L._scrypt(word, salt)
        self.assertEqual((sys.getrefcount(word), sys.getrefcount(salt)), before)
        self.assertEqual((L._pbkdf2('sha256', word, salt, 1000), L._scrypt(word, salt)), first)

    def test_questions_that_look_alike_are_told_apart(self):
        self.assertNotEqual(L._pbkdf2('sha256', b'ab', b'cdef', 1000), L._pbkdf2('sha256', b'abc', b'def', 1000))
        self.assertNotEqual(L._pbkdf2('sha256', b'ab', b'cdef', 1000), L._pbkdf2('sha256', b'ab', b'cdef', 1001))

    def test_keys_of_a_script_are_let_go(self):
        key, iv, plain = 'k' * 32, bytes(range(12)), b'function start() { return "a plain text"; }\n' * 4
        data = iv + L._counted(key.encode(), L._gcm(key.encode(), iv), plain)
        text = '# ' + 'decr' + 'ypt with a' + 'es-g' + 'cm\n'
        self.assertEqual(L.opened(text, [key, base64.b64encode(data).decode()]), [plain])
        self.assertEqual(L._STREAMS, {})


if __name__ == '__main__':
    unittest.main()
