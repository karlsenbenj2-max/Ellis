# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Whole programs in one JavaScript file: single words of a dozen megabytes must not add up to an alarm, and a harmful part that
somebody has put into such a file must still be found."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env
import engine as E


def plain(s):
    """No sample stands in this file as it would in a real one."""
    return s.replace('~', '')


FILL = 'function f%d(a,b){const c=a+b*%d;return c>9?{x:c,y:[a,b]}:null}\n'
ENCODED = plain("var q=ev~al(Buf~fer.from('Y29uc29sZS5sb2coMSk7Y29uc29sZS5sb2coMik7','base~64').toString());\n")
RUNS = plain('var k={run:"ev~al(",f:function(s){return ev~al(s)}};\n')
BLOCK = 'var font="' + 'd09GMgABAAAAAAxkAA4AAAAAFfwAAAwNAAEAAAAAA' * 60 + '";\n'
ADDRESS = 'var dns="http://8.8.4.4/query";\n'
HIDDEN = plain('var args=["-win~dowstyle hid~den"];\n')


def fill(kb, n=0):
    out, size = [], 0
    while size < kb * 1024:
        out.append(FILL % (n + len(out), len(out)))
        size += len(out[-1])
    return ''.join(out)


def rate(text, name='app.js'):
    r = E.new_result('D:\\x\\' + name)
    E.analyze_blob(r, name, text.encode(), E.new_ctx(seconds=120), 0)
    E.finalize(r)
    return r


class LargePrograms(unittest.TestCase):
    def test_words_far_apart_do_not_add_up(self):
        """VS Code's 26 MB were High for five of them."""
        parts = [RUNS, BLOCK, ADDRESS, HIDDEN]
        r = rate(''.join(fill(200, i * 9000) + p for i, p in enumerate(parts)) + fill(200))
        self.assertLess(r['score'], 20, r['reasons'])

    def test_close_together_they_count(self):
        for before, after in ((300, 300), (0, 600), (600, 0), (4070, 60), (4100, 100)):       # (4 MB: where the next piece begins)
            with self.subTest(before=before, after=after):
                r = rate(fill(before) + RUNS + BLOCK + fill(20) + HIDDEN + ADDRESS + fill(after))
                self.assertGreaterEqual(r['score'], 45, r['reasons'])
                self.assertFalse(r['incomplete'])

    def test_a_harmful_line_in_a_library(self):
        """What is put into a stolen package: found wherever it stands, and no less than in a file of its own."""
        alone = rate(ENCODED)
        self.assertGreaterEqual(alone['score'], 20, alone['reasons'])
        for before, after in ((0, 400), (200, 200), (400, 0), (4080, 30)):
            with self.subTest(before=before, after=after):
                self.assertGreaterEqual(rate(fill(before) + ENCODED + fill(after))['score'], 20)

    def test_strong_signs_count_anywhere(self):
        line = plain('ps("Add-MpPref~erence -Exclu~sionPath C:/");\n')
        self.assertGreaterEqual(rate(fill(500) + line + fill(500))['score'], 25)

    def test_a_script_for_windows_is_none(self):
        """However long it is: what uses the script host is rated as before."""
        line = plain('var s=new ActiveX~Object("WScr~ipt.Shell");s.R~un("x");\n')
        a, b = rate(line + RUNS + HIDDEN), rate(line + RUNS + fill(400) + HIDDEN)
        self.assertGreaterEqual(b['score'], a['score'])

    def test_a_program_that_lists_browser_profiles(self):
        state = 'const p=JSON.parse(read(join(dir,"Local State"),"utf-8"));const last=p?.profile?.last_used;\n'
        other = 'const jar=open(dir+"/Cookies");\n'
        self.assertLess(rate(fill(300) + state + fill(200) + other + fill(100))['score'], 20)
        self.assertGreaterEqual(rate(fill(300) + state + 'const key=p.os_cry~pt;'.replace('~', '') + fill(200))['score'], 20)

    def test_a_text_that_the_program_itself_puts_into_powershell(self):
        line = plain("const a=`[Text.Encoding]::UTF8.GetString([Convert]::FromBase~64String('%s'))`,b=`Invoke-Expr~ession (${a})`;\n")
        self.assertLess(rate(fill(300) + line % '${enc(text)}' + fill(300))['score'], 20)
        self.assertGreaterEqual(rate(fill(300) + line % 'aWV4IDE=' + fill(300))['score'], 20)

    def test_words_put_together_are_read_in_every_part(self):
        """The copy with the words put together holds only the parts where that happens."""
        line = plain("var p='po'+'wersh'+'ell',u='down'+'loadstr'+'ing';\n")
        long = (fill(300) + line + fill(300) + "x='a'+'b';\n" + fill(100)).lower()
        built = E.unbuild_parts(long)
        self.assertIn(plain('power~shell'), built)
        self.assertIn(plain('download~string'), built)
        self.assertIn("'ab'", built)
        self.assertLess(len(built), len(long) // 10)
        self.assertEqual(E.unbuild_parts(fill(300).lower()), '')

    def test_speed(self):
        """Texts that are made to be cut in half again and again, or are nothing but words put together."""
        for name, text in (('all signs everywhere', (RUNS + HIDDEN + ADDRESS) * 9000), ('all put together', "a='b'+'c';" * 110_000)):
            with self.subTest(name):
                t = time.perf_counter()
                rate(text)
                self.assertLess(time.perf_counter() - t, 25)


if __name__ == '__main__':
    unittest.main()
