# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts that carry their code encrypted and the key beside it (locked.py). Everything is encrypted here, in memory, and only rated."""
import base64
import gzip
import hashlib
import random
import sys
import time
import unittest

from tests import _env  # noqa: F401  (scratch data folder)
import engine as E
import locked as L
import undisguise as U
from tests.test_carried import P as PROGRAM
from tests.test_disguised_commands import COMMANDS
from tests.test_disguised_scripts import level

r = random.Random(6)
K, IV, SALT, WORD = r.randbytes(32), r.randbytes(16), r.randbytes(8), b'Summer2026'
FINE = ('Write-Host "hello to all of you out there"', 'The quick brown fox jumps over the lazy dog', '{"theme": "dark", "size": 12, "name": "example"}')
HEX = bytes.fromhex


def plain(t):
    return t.replace('~~', '')


def b64(b):
    return base64.b64encode(b).decode()


def nums(b):
    return ','.join(map(str, b))


def pad(b, n=16):
    return b + bytes([n - len(b) % n]) * (n - len(b) % n)


def cbc(b, k=K, iv=IV, name='AES'):
    out, n = b'', len(iv)
    b = pad(b, n)
    for i in range(0, len(b), n):
        iv = L.blocks(k, bytes(x ^ y for x, y in zip(b[i:i + n], iv)), False, name)
        out += iv
    return out


def cfb8(b, k, iv):
    out = b''
    for c in b:
        out += bytes([c ^ L.blocks(k, (iv + out)[-16:], False)[0]])
    return out


def evp(n=48):
    d = x = b''
    while len(d) < n:
        x = hashlib.md5(x + WORD + SALT).digest()
        d += x
    return d[:n]


def fernet(b, k):
    x = b'\x80' + bytes(8) + IV + cbc(b, k[16:])
    return base64.urlsafe_b64encode(x + hashlib.sha256(x).digest()).decode()


def secure(b, k):
    return '76492d1116743f0423413b16050a5345' + b64(('2|' + b64(IV) + '|' + cbc(b.decode().encode('utf-16-le'), k).hex()).encode('utf-16-le'))


NET, FB = '$a=[System.Security.Cryptography.Aes]::Create();', '[Convert]::FromBase64String'
RUN = plain(';i~~ex $t')
OPEN = ';$x=$a.CreateDecryptor();$o=$x.TransformFinalBlock($d,0,$d.Length);$t=[Text.Encoding]::UTF8.GetString($o)' + RUN
KEYED = f"{NET}$a.Key={FB}('{b64(K)}');$a.IV={FB}('{b64(IV)}');$d={FB}("
PY, JS = plain('\nimport os\nos.sys~~tem(t)'), plain(';require("child_pro~~cess").ex~~ec(t)')
PBK = hashlib.pbkdf2_hmac('sha1', WORD, SALT, 1000, 48)
WAYS = {
    'base64 key': ('ps1', lambda x: f"{KEYED}'{b64(cbc(x))}'){OPEN}"),
    'start in front': ('ps1', lambda x: f"{NET}$a.Key={FB}('{b64(K)}');$d={FB}('{b64(IV + cbc(x))}');$a.IV=$d[0..15];$d=$d[16..($d.Length-1)]{OPEN}"),
    'no start': ('ps1', lambda x: f"{NET}$a.Mode='ECB';$a.Key={FB}('{b64(K[:16])}');$d={FB}('{b64(L.blocks(K[:16], pad(x), False))}'){OPEN}"),
    'numbers': ('ps1', lambda x: f"{NET}$a.Key=[byte[]]({nums(K)});$a.IV=[byte[]]({nums(IV)});$d=[byte[]]({nums(cbc(x))}){OPEN}"),
    'key from a word': ('ps1', lambda x: f"{NET}$a.Key=[Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes('{WORD.decode()}'));$a.IV=New-Object byte[] 16;$d={FB}('{b64(cbc(x, hashlib.sha256(WORD).digest(), bytes(16)))}'){OPEN}"),
    'key in two pieces': ('ps1', lambda x: f"{NET}$k='{b64(K)[:20]}'+'{b64(K)[20:]}';$a.Key={FB}($k);$a.IV={FB}('{b64(IV)}');$d={FB}('{b64(cbc(x))}'){OPEN}"),
    'key backwards': ('ps1', lambda x: f"{NET}$k='{b64(K)[::-1]}';$a.Key={FB}(-join $k[-1..-($k.Length)]);$a.IV={FB}('{b64(IV)}');$d={FB}('{b64(cbc(x))}'){OPEN}"),
    'gzip inside': ('ps1', lambda x: f"{KEYED}'{b64(cbc(gzip.compress(x)))}');$o=$a.CreateDecryptor().TransformFinalBlock($d,0,$d.Length);$t=(New-Object IO.StreamReader((New-Object IO.Compression.GzipStream((New-Object IO.MemoryStream(,$o)),'Decompress')))).ReadToEnd(){RUN}"),
    'base64 inside': ('ps1', lambda x: f"{KEYED}'{b64(cbc(b64(x).encode()))}');$o=$a.CreateDecryptor().TransformFinalBlock($d,0,$d.Length);$t=[Text.Encoding]::UTF8.GetString({FB}([Text.Encoding]::UTF8.GetString($o))){RUN}"),
    'pbkdf2': ('ps1', lambda x: f"{NET}$k=New-Object Security.Cryptography.Rfc2898DeriveBytes('{WORD.decode()}',{FB}('{b64(SALT)}'),1000);$a.Key=$k.GetBytes(32);$a.IV=$k.GetBytes(16);$d={FB}('{b64(cbc(x, PBK[:32], PBK[32:]))}'){OPEN}"),
    'secure string': ('ps1', lambda x: plain(f"$s='{secure(x, bytes(range(3, 35)))}'|ConvertTo-Secure~~String -Key (3..34);$t=[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))") + RUN),
    'rc4': ('js', lambda x: f"var k='{WORD.decode()}',h=atob('{b64(L.rc4(WORD, x))}'),s=[],j=0,t='';for(var i=0;i<256;i++)s[i]=i;for(i=0;i<256;i++){{j=(j+s[i]+k.charCodeAt(i%k.length))%256;var q=s[i];s[i]=s[j];s[j]=q}}i=j=0;for(var y=0;y<h.length;y++){{i=(i+1)%256;j=(j+s[i])%256;q=s[i];s[i]=s[j];s[j]=q;t+=String.fromCharCode(h.charCodeAt(y)^s[(s[i]+s[j])%256])}}{JS}"),
    'cryptojs': ('js', lambda x: f"var C=require('crypto-js');var t=C.AES.decrypt('{b64(b'Salted__' + SALT + cbc(x, evp()[:32], evp()[32:]))}','{WORD.decode()}').toString(C.enc.Utf8){JS}"),
    'node': ('js', lambda x: f"var c=require('crypto');var p='{IV.hex()}:{cbc(x).hex()}'.split(':');var d=c.createDecipheriv('aes-256-cbc',Buffer.from('{b64(K)}','base64'),Buffer.from(p[0],'hex'));var t=d.update(p[1],'hex','utf8')+d.final('utf8'){JS}"),
    'fernet': ('py', lambda x: f"from cryptography.fernet import Fernet\nt=Fernet(b'{base64.urlsafe_b64encode(K).decode()}').decrypt(b'{fernet(x, K)}').decode(){PY}"),
    'bytes': ('py', lambda x: f"from Crypto.Cipher import AES\nk={K[:16]!r}\niv={IV!r}\nt=AES.new(k,AES.MODE_CBC,iv).decrypt({cbc(x, K[:16])!r}).decode(){PY}"),
    'gcm': ('py', lambda x: f"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport base64\nd=base64.b64decode('{b64(IV[:12] + L._counted(K, L._gcm(K, IV[:12]), x) + bytes(16))}')\nt=AESGCM(base64.b64decode('{b64(K)}')).decrypt(d[:12],d[12:],None).decode(){PY}"),
    'ctr': ('py', lambda x: f"from Crypto.Cipher import AES\nk=bytes.fromhex('{K.hex()}')\nn=bytes.fromhex('{IV[:8].hex()}')\nt=AES.new(k,AES.MODE_CTR,nonce=n).decrypt(bytes.fromhex('{L._counted(K, IV[:8] + bytes(8), x).hex()}')).decode(){PY}"),
    'eax': ('py', lambda x: f"from Crypto.Cipher import AES\nk=bytes.fromhex('{K.hex()}')\nn=bytes.fromhex('{IV.hex()}')\nt=AES.new(k,AES.MODE_EAX,nonce=n).decrypt(bytes.fromhex('{L._counted(K, L._eax(K, IV), x).hex()}')).decode(){PY}"),
    'cfb': ('py', lambda x: f"from Crypto.Cipher import AES\nk=bytes.fromhex('{K.hex()}')\nn=bytes.fromhex('{IV.hex()}')\nt=AES.new(k,AES.MODE_CFB,n).decrypt(bytes.fromhex('{cfb8(x, K, IV).hex()}')).decode(){PY}"),
}
if sys.platform == 'win32':
    WAYS['3des'] = ('ps1', lambda x: f"$a=[System.Security.Cryptography.TripleDES]::Create();$a.Key={FB}('{b64(K[:24])}');$a.IV={FB}('{b64(IV[:8])}');$d={FB}('{b64(cbc(x, K[:24], IV[:8], '3DES'))}'){OPEN}")


def opened(ext, t):
    return L._opened(t, [s for s, _ in U.strings(t, ext)])


class Ciphers(unittest.TestCase):
    """What the standards and the makers give as examples."""

    def both(self, test):
        test()
        kept = dict(L._WINDOWS)
        try:
            L._WINDOWS.update({'AES': None, '3DES': None})
            test()
        finally:
            L._WINDOWS.clear()
            L._WINDOWS.update(kept)

    def test_aes(self):                                     # FIPS 197, appendix C
        def test():
            key, text = bytes(range(32)), HEX('00112233445566778899aabbccddeeff')
            for n, says in ((16, '69c4e0d86a7b0430d8cdb78070b4c55a'), (24, 'dda97ca4864cdfe06eaf70a0ec0d7191'), (32, '8ea2b7ca516745bfeafc49904b496089')):
                self.assertEqual(L.blocks(key[:n], text, False).hex(), says)
                self.assertEqual(L.blocks(key[:n], HEX(says) * 3), text * 3)
        self.both(test)

    def test_ways_of_a_stream(self):
        def test():
            k, text = HEX('2b7e151628aed2a6abf7158809cf4f3c'), HEX('6bc1bee22e409f96e93d7e117393172a')          # SP 800-38A
            self.assertEqual(L._counted(k, bytes(range(0xf0, 0x100)), text).hex(), '874d6191b620e3261bef6864990db6ce')
            self.assertEqual(L._bytewise(k, bytes(range(16)), HEX('3b79424c9c0dd436bace9e0ed4586a4f32b9')), text + b'\xae\x2d')
            k, text = HEX('feffe9928665731c6d6a8f9467308308'), HEX('d9313225f88406e5a55909c5aff5269a')          # the GCM paper, 3 and 6
            self.assertEqual(L._counted(k, L._gcm(k, HEX('cafebabefacedbaddecaf888')), text).hex(), '42831ec2217774244b7221b784d0d49c')
            long = HEX('9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b')
            self.assertEqual(L._counted(k, L._gcm(k, long), text).hex(), '8ce24998625615b603a033aca13fb894')
            k, n = HEX('8395fcf1e95bebd697bd010bc766aac3'), HEX('22e7add93cfc6393c57ec0b3c17d6b44')             # the EAX paper
            self.assertEqual(L._counted(k, L._eax(k, n), HEX('ca40d7446e545ffaed3bd12a740a659ffbbb3ceab7')).hex(), 'cb8920f87a6c75cff39627b56e3ed197c552d295a7')
        self.both(test)

    def test_rc4_and_fernet(self):
        self.assertEqual(L.rc4(b'Key', b'Plaintext').hex(), 'bbf316e8d940af0ad3')
        t = "Fernet('cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=').decrypt('%s')"                               # the example has five letters: too few to be sure
        x = L._chained(base64.urlsafe_b64decode('cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=')[16:], HEX('2d36d5ca46556299fde13008633804b2'), [bytes(range(16))])
        self.assertEqual(x, [])
        self.assertEqual(opened('py', t % fernet(b'hello out there, all of you', base64.urlsafe_b64decode('cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4='))), [b'hello out there, all of you'])


class Scripts(unittest.TestCase):
    def test_what_is_encrypted_counts(self):
        for name, (ext, f) in WAYS.items():
            bare = level(ext, f(FINE[1].encode()))
            for i, c in enumerate(COMMANDS):
                with self.subTest(way=name, command=i):
                    self.assertGreater(level(ext, f(c.encode()))[1], bare[1])

    def test_harmless_stays_harmless(self):
        for name, (ext, f) in WAYS.items():
            for i, x in enumerate(FINE):
                with self.subTest(way=name, text=i):
                    self.assertEqual(level(ext, f(x.encode()))[0], 'low')

    def test_without_what_windows_brings(self):
        kept = dict(L._WINDOWS)
        try:
            L._WINDOWS.update({'AES': None, '3DES': None})
            for name, (ext, f) in WAYS.items():
                if name not in ('3des', 'gzip inside', 'base64 inside', 'secure string'):
                    with self.subTest(way=name):
                        self.assertTrue(any(COMMANDS[1].encode() in x for x in opened(ext, f(COMMANDS[1].encode()))))
        finally:
            L._WINDOWS.clear()
            L._WINDOWS.update(kept)

    def test_other_strings_do_not_help(self):
        q, words = random.Random(4), 'red blue table window garden yellow little morning paper silver'.split()

        def more(ext):
            return ''.join(f"{'$' * (ext == 'ps1')}v{i}='{' '.join(q.choice(words) for _ in range(q.randint(1, 4)))}{i}'{';' * (ext == 'js')}\n" for i in range(300))
        for name, (ext, f) in WAYS.items():
            with self.subTest(way=name):
                t = more(ext) + f(COMMANDS[1].encode()) + '\n' + more(ext)
                self.assertTrue(any('encrypted' in how for how, _ in U.layers(t, ext)))

    def test_programs(self):
        for name in ('base64 key', 'start in front', 'gzip inside', 'fernet', 'ctr', 'cryptojs', 'rc4'):
            ext, f = WAYS[name]
            with self.subTest(way=name):
                x = level(ext, f(PROGRAM))
                self.assertIn(x[0], ('high', 'critical'))
                self.assertTrue(any(E.CARRIES in w for w in x[2]))

    def test_a_wrong_key_gives_nothing(self):
        q = random.Random(8)
        for name, (ext, f) in WAYS.items():
            t = f(COMMANDS[1].encode())
            for x in (b64(K), K.hex(), nums(K), repr(K[:16]), b64(K)[::-1], b64(K)[:20], b64(K[:16]), b64(K[:24]), base64.urlsafe_b64encode(K).decode(), '(3..34)', WORD.decode()):
                y = {b64(K): b64(q.randbytes(32)), K.hex(): q.randbytes(32).hex(), nums(K): nums(q.randbytes(32)), '(3..34)': '(4..35)', repr(K[:16]): repr(q.randbytes(16))}.get(x)
                t = t.replace(x, y or b64(q.randbytes(32))[:len(x)])
            with self.subTest(way=name):
                self.assertFalse([x for x in opened(ext, t) if COMMANDS[1].encode()[20:] in x])
        t = 'aes ctr rc4 ' + ' '.join(f"'{b64(q.randbytes(n))}'" for n in (16, 32, 24, 32, 16, 48, 64, 160, 320, 4800) * 3)
        self.assertEqual(opened('ps1', t), [])

    def test_inputs_made_to_be_slow(self):
        q = random.Random(2)
        for name, t in {
                'keys': 'aes gcm pbkdf2 scrypt passwordderivebytes 1000 999999 ' + ' '.join(f"'{b64(q.randbytes(32))}'" for _ in range(3000)),
                'data': "aes eax cfb '" + b64(q.randbytes(3_000_000)) + "' " + ' '.join(f"'{b64(q.randbytes(32))}'" for _ in range(100)),
                'numbers': 'aes ' + '1,' * 300_000, 'quotes': 'aes 256 ' * 20_000 + '"' * 100_001, 'dots': 'aes ' + '1..' * 100_000, 'words': "aes '" + '\ud800' * 200 + "'"}.items():
            with self.subTest(input=name):
                a = time.monotonic()
                opened('ps1', t)
                self.assertLess(time.monotonic() - a, 12)


if __name__ == '__main__':
    unittest.main()
