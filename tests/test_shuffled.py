# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A script may hide a command by moving its letters to other places and putting them back when it runs. Whatever the order, the command
must be seen, and a harmless text moved the same way must stay quiet. The scripts are only text in memory; nothing is run or written."""
import base64
import random
import time
import unittest

from tests import _env  # noqa: F401
from tests.test_disguised_commands import COMMANDS
from tests.test_disguised_scripts import level

import shuffled

P = lambda t: t.replace('~~', '')
FINE = ['echo hello to all of you out there', 'The quick brown fox jumps over the lazy dog', 'C:\\Program Files\\Example\\example.exe --version']
jq = lambda s: '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
vq = lambda s: '"' + s.replace('"', '""') + '"'
pq = lambda s: "'" + s.replace("'", "''") + "'"
nums = lambda n: ','.join(map(str, n))
JS, VB, PS, PY = (P(x) for x in (';new Active~~XObject("WScr~~ipt.Sh~~ell").Ru~~n(r,0)', '\nCreate~~Object("WScr~~ipt.Sh~~ell").Ru~~n r,0', ';i~~ex $r', '\nimport os\nos.sys~~tem(r)'))
Q = [2, 4, 0, 3, 1]


def order(n, seed=4):
    o = list(range(n))
    random.Random(seed).shuffle(o)
    return o


placed = lambda x, o: ''.join(x[k] for k in o)
inverse = lambda o: [o.index(i) for i in range(len(o))]
blocks = lambda x, k, f: ''.join(f(x[i:i + k]) for i in range(0, len(x), k))
ends = lambda x: ''.join(x[i // 2] if i % 2 == 0 else x[-1 - i // 2] for i in range(len(x)))
columns = lambda x, k: ''.join(x[a::k] for a in range(k))
pad = lambda x, k: x + ' ' * (-len(x) % k)
b64 = lambda x: base64.b64encode(x.encode()).decode()
junk = lambda x, k: ''.join(c + ''.join(random.Random(i).choices('qzjxkvyw', k=k - 1)) for i, c in enumerate(x))


def fence(x, k):
    rows = [''] * k
    for i, c in enumerate(x):
        j = i % (2 * k - 2)
        rows[min(j, 2 * k - 2 - j)] += c
    return ''.join(rows)


def steps(x):
    x += ' ' * (len(x) % 7 == 0)
    return ''.join(x[i * pow(7, -1, len(x)) % len(x)] for i in range(len(x)))


def snake(x):
    x = pad(x, 8)
    return ''.join(x[r * 8 + (c if r % 2 == 0 else 7 - c)] for c in range(8) for r in range(len(x) // 8))


def pairs(n):
    r = random.Random(3)
    return [(r.randrange(n), r.randrange(n)) for _ in range(12)]


def swapped(x):
    x = list(x)
    for a, b in pairs(len(x))[::-1]:
        x[a], x[b] = x[b], x[a]
    return ''.join(x)


WAYS = {
    'halves': ('py', lambda x: f'h={jq(columns(x, 2))}\nn=(len(h)+1)//2\nr="".join(h[i//2] if i%2==0 else h[n+i//2] for i in range(len(h))){PY}'),
    'three columns': ('js', lambda x: f'var h={jq(columns(pad(x, 3), 3))},n=h.length/3,r="";for(var i=0;i<n;i++)for(var j=0;j<3;j++)r+=h.charAt(j*n+i){JS}'),
    'pairs': ('js', lambda x: f'var h={jq(blocks(x, 2, lambda y: y[::-1]))},r="";for(var i=0;i<h.length;i+=2)r+=h.charAt(i+1)+h.charAt(i){JS}'),
    'blocks backwards': ('vbs', lambda x: f'h={vq(blocks(x, 6, lambda y: y[::-1]))}\nFor i=1 To Len(h) Step 6\nr=r & StrReverse(Mid(h,i,6))\nNext{VB}'),
    'list from 1': ('vbs', lambda x: f'h={vq(placed(x, order(len(x))))}\no=Array({nums(k + 1 for k in inverse(order(len(x))))})\nFor i=0 To UBound(o)\nr=r & Mid(h,o(i),1)\nNext{VB}'),
    'list': ('ps1', lambda x: f'$h={pq(placed(x, order(len(x))))};$r=-join $h[{nums(inverse(order(len(x))))}]{PS}'),
    'list the other way': ('py', lambda x: f'h={jq(placed(x, order(len(x))))}\no=[{nums(order(len(x)))}]\nr=[""]*len(h)\nfor i,k in enumerate(o):\n    r[k]=h[i]\nr="".join(r){PY}'),
    'list as text': ('js', lambda x: f'var h={jq(placed(x, order(len(x))))},o="{" ".join(map(str, inverse(order(len(x)))))}".split(" "),r="";for(var i in o)r+=h[o[i]]{JS}'),
    'list for blocks': ('js', lambda x: f'var h={jq(blocks(pad(x, 5), 5, lambda y: placed(y, Q)))},o=[{nums(inverse(Q))}],r="";for(var i=0;i<h.length;i++)r+=h.charAt(5*Math.floor(i/5)+o[i%5]){JS}'),
    'blocks in another order': ('py', lambda x: (lambda y: f'h={jq("".join(y[len(y) // 5 * a:len(y) // 5 * (a + 1)] for a in Q))}\nq=[{nums(inverse(Q))}]\nn=len(h)//5\nr="".join(h[a*n:a*n+n] for a in q){PY}')(pad(x, 5))),
    'swaps': ('js', lambda x: f'var h={jq(swapped(x))}.split(""),s=[{",".join(f"[{a},{b}]" for a, b in pairs(len(x)))}];for(var i=0;i<s.length;i++){{var t=h[s[i][0]];h[s[i][0]]=h[s[i][1]];h[s[i][1]]=t}}var r=h.join(""){JS}'),
    'turned': ('py', lambda x: f'h={jq(x[-9:] + x[:-9])}\nr=h[9:]+h[:9]{PY}'),
    'both ends': ('js', lambda x: f'var h={jq(ends(x))},a="",b="";for(var i=0;i<h.length;i++)if(i%2)b=h.charAt(i)+b;else a+=h.charAt(i);var r=a+b{JS}'),
    'steps': ('py', lambda x: f'h={jq(steps(x))}\nr="".join(h[i*7%len(h)] for i in range(len(h))){PY}'),
    'fence': ('py', lambda x: f'h={jq(fence(x, 3))}\nn=len(h)\np=sorted(range(n),key=lambda i:min(i%4,4-i%4))\nr=[""]*n\nfor c,i in zip(h,p):\n    r[i]=c\nr="".join(r){PY}'),
    'snake': ('py', lambda x: f'h={jq(snake(x))}\nw=8\nn=len(h)//w\nr="".join(h[(c if a%2==0 else w-1-c)*n+a] for a in range(n) for c in range(w)){PY}'),
    'halves backwards': ('js', lambda x: f'var h={jq(columns(x, 2)[::-1])}.split("").reverse().join(""),n=Math.ceil(h.length/2),r="";for(var i=0;i<n;i++)r+=h.charAt(i)+h.charAt(n+i){JS}'),
    'words': ('js', lambda x: f'var h={jq(" ".join(w[::-1] for w in x.split(" ")))}.split(" "),r=[];for(var i=0;i<h.length;i++)r.push(h[i].split("").reverse().join(""));r=r.join(" "){JS}'),
    'others between': ('ps1', lambda x: f'$h={pq(junk(x, 4))};$r="";for($i=0;$i -lt $h.Length;$i+=4){{$r+=$h[$i]}}{PS}'),
    'three texts': ('vbs', lambda x: f'a={vq(x[::3])}\nb={vq(x[1::3])}\nc={vq(x[2::3])}\nFor i=1 To Len(a)\nr=r & Mid(a,i,1) & Mid(b,i,1) & Mid(c,i,1)\nNext{VB}'),
    'halves of base64': ('js', lambda x: f'var h={jq(columns(b64(x), 2))},n=Math.ceil(h.length/2),r="";for(var i=0;i<n;i++)r+=h.charAt(i)+h.charAt(n+i);r=atob(r){JS}'),
    'numbers': ('js', lambda x: f'var h=[{nums(map(ord, columns(x, 2)))}],n=Math.ceil(h.length/2),r="";for(var i=0;i<n;i++)r+=String.fromCharCode(h[i])+(n+i<h.length?String.fromCharCode(h[n+i]):""){JS}'),
    'halves and a key': ('js', lambda x: f'var h=[{nums(ord(c) ^ 23 for c in columns(x, 2))}],n=Math.ceil(h.length/2),r="";for(var i=0;i<n;i++)r+=String.fromCharCode(h[i]^23)+(n+i<h.length?String.fromCharCode(h[n+i]^23):""){JS}'),
}


class Shuffled(unittest.TestCase):
    def test_no_order_hides_a_command(self):
        for name, (ext, make) in WAYS.items():
            for i, x in enumerate(COMMANDS):
                with self.subTest(way=name, command=i):
                    self.assertNotEqual(level(ext, make(x))[0], 'low')

    def test_harmless_texts_in_the_same_orders(self):
        for name, (ext, make) in WAYS.items():
            for i, x in enumerate(FINE):
                with self.subTest(way=name, text=i):
                    self.assertEqual(level(ext, make(x))[0], 'low')

    def test_a_long_text_is_put_in_order_whole(self):
        x = COMMANDS[1] + ' ' + 'and so on ' * 300 + 'end.'
        loop = 'var r="";for(var i=0;i<n;i++)r+=h.charAt(i)+h.charAt(n+i)'
        self.assertIn(x, [y.strip() for y in shuffled.commands(loop + ' 2', [columns(x, 2)])])

    def test_ordinary_texts_give_nothing(self):
        loop = 'for(var i=0;i<h.length;i+=2)r+=h.charAt(i+1)+h.charAt(i);r.split("").reverse().join("")'
        texts = ['Import the function from the shell and download it to the system', 'https://example.com/a/download?function=execute',
                 'abcdefghijklmnopqrstuvwxyz0123456789', '.main-header{color:#fff;margin:0 auto}', *FINE]
        self.assertEqual(shuffled.commands(loop, texts), [])
        self.assertEqual(shuffled.commands('var x = 1;', [columns(COMMANDS[1], 2)]), [])     # (nothing there that moves letters)

    def test_a_word_that_was_there_all_along_is_not_new(self):
        loop = 'r+=h.charAt(i*2);r.split("").reverse().join("")'
        self.assertEqual(shuffled.commands(loop, ['#%x function :: import ][ zq vv xk jq']), [])

    def test_hostile_texts_take_no_time(self):
        r = random.Random(1)
        some = lambda n: ''.join(r.choice('etaoinshrdlu cmpw.:/\\-$') for _ in range(n))
        loop = '\nfor(var i=0;i<h.length;i+=2)r+=h.charAt(i+3)+h.charAt(i*7%11+5+9+13+17+19+23+29);String.fromCharCode(1)\n'
        row = lambda k, n: ','.join(str(r.randrange(k)) for _ in range(n))
        for name, text, strings in (
                ('strings', loop, [some(300) for _ in range(900)]), ('long', loop, [some(19_000) for _ in range(20)]),
                ('loops', loop * 2000, [some(2000)]), ('brackets', loop + 'a[' * 100_000, [some(2000)]),
                ('lists', loop + '\n'.join('[' + row(9000, 9000) + ']' for _ in range(5)), [some(9000)]),
                ('numbers', loop + '\n'.join('[' + row(256, 9000) + ']' for _ in range(6)), [some(9000)]),
                ('swaps', loop + '[' + '[1,2],' * 40_000 + ']', [some(9000)]), ('neighbours', loop, [some(7) for _ in range(25_000)]),
                ('spaces', loop + '-join ' + ' ' * 200_000, [some(900)])):
            with self.subTest(name):
                a = time.process_time()
                shuffled.commands(text, strings)
                self.assertLess(time.process_time() - a, 3)


if __name__ == '__main__':
    unittest.main()
