# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts that run code out of a picture, the registry or unseen characters (stash.py). The texts only show the way; the files they name do not
exist, and nothing is run. '~~' splits telling words so that no antivirus takes this file for what it describes."""
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
import stash as S

P = lambda s: s.replace('~~', '')
PICTURE = {
    'ps1 text': ('ps1', '$b=[IO.File]::ReadAll~~Bytes("$PSScriptRoot\\logo.png")\n$t=[Text.Encoding]::UTF8.GetString($b[5000..9000])\nInvoke-Expres~~sion $t'),
    'ps1 pipe': ('ps1', '$t = Get-Content "$PSScriptRoot\\logo.jpg" -Tail 1\n$t | i~~ex'),
    'ps1 program': ('ps1', '$b=[IO.File]::ReadAll~~Bytes("$PSScriptRoot\\logo.png")\n[Reflection.Assem~~bly]::Load([byte[]]$b[5000..90000]).EntryPoint.Invoke($null,$null)'),
    'ps1 pixels': ('ps1', '$g=New-Object System.Drawing.Bitmap("$PSScriptRoot\\logo.png")\n$o=@();0..99|%{$x=$_;0..99|%{$p=$g.GetPixel($x,$_);$o+=$p.R}}\nI~~EX([Text.Encoding]::ASCII.GetString([byte[]]$o))'),
    'py behind the end': ('py', 'd=open("logo.png","rb").read()\nex~~ec(d[d.index(b"IEND")+8:].decode())'),
    'py font': ('py', 'data = open("assets/font.ttf", "rb").read()[1024:]\nex~~ec(bytes(b ^ 23 for b in data))'),
    'py with': ('py', 'with open("logo.png", "rb") as f:\n    data = f.read()\ncode = data[900:]\nex~~ec(code)'),
    'py pixels': ('py', 'from PIL import Image\nim=Image.open("logo.png")\ns="".join(chr(p[0]) for p in im.getdata())\nex~~ec(s)'),
    'js behind the end': ('js', 'const fs=require("fs");const d=fs.readFileSync(__dirname+"/logo.png");\nev~~al(d.slice(d.indexOf("IEND")+8).toString());'),
    'js font': ('js', 'const fs=require("fs");const d=fs.readFileSync("assets/font.woff2","utf8");\nnew Func~~tion(d.split("//S")[1])();'),
    'js in one': ('js', 'const fs=require("fs"),vm=require("vm");vm.runIn~~ThisContext(fs.readFileSync(__dirname+"/icon.svg","utf8").split("<!--")[1])'),
    'php': ('php', '<?php inc~~lude("uploads/logo.jpg"); ?>'),
    'lua': ('lua', 'local f=io.open("logo.png","rb");local d=f:read("*a");load~~string(d:sub(5000))()'),
}
REGISTRY = {
    'vbs': ('vbs', 'Set s=CreateObject("WScript.Shell")\nExecuteGlo~~bal s.RegRead("HKCU\\Software\\App\\Data")'),
    'ps1': ('ps1', 'I~~EX (Get-ItemProperty "HKCU:\\Software\\App").Data'),
    'ps1 in two': ('ps1', '$x = (Get-ItemProperty "HKCU:\\Software\\App").Data\n[ScriptBlock]::Cre~~ate($x).Invoke()'),
    'py': ('py', 'import winreg\nk=winreg.OpenKey(winreg.HKEY_CURRENT_USER,r"Software\\App")\nex~~ec(winreg.QueryValueEx(k,"Data")[0])'),
}
UNSEEN = 'const s=v=>[...v].map(w=>(w=w.codePointAt(0),w>=0xFE~~00&&w<=0xFE0F?w-0xFE~~00:w>=0xE0~~100?w-0xE0~~100+16:null)).filter(x=>x!==null);\nev~~al(Buffer.from(s(`x`)).toString("utf-8"));'
FINE = {
    'py version': ('py', 'exec(open("pkg/version.py").read())'),
    'py picture': ('py', 'from PIL import Image\nim=Image.open("logo.png")\nprint(im.size)\nexec(open("setup.py").read())'),
    'py other name': ('py', 'data=open("logo.png","rb").read()\nsave(data)\ncode=build()\nexec(code)'),
    'js template': ('js', 'const fs=require("fs");const t=fs.readFileSync(__dirname+"/icon.svg","utf8");module.exports=t.replace("a","b");'),
    'js own code': ('js', 'const fs=require("fs"),vm=require("vm");vm.runInThisContext(fs.readFileSync("lib/a.js","utf8"),"lib/a.js");'),
    'js of a page': ('js', 'function a(e){e.open("GET","/logo.png");let t=e;return t}function b(t){return eval(t)}'),
    'js far apart': ('js', 'const d=fs.readFileSync("a.png");use(d);\n' + 'f(1);\n' * 2000 + 'function g(d){return eval(d)}'),
    'ps1 takes a program away': ('ps1', '$u=(Get-ItemProperty "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App").UninstallString\nInvoke-Expression $u'),
    'ps1 picture': ('ps1', '$form.BackgroundImage=[System.Drawing.Image]::FromFile("$PSScriptRoot\\logo.png")\nInvoke-Expression $command'),
    'php shows a picture': ('php', '<?php include("head.php"); echo base64_encode(file_get_contents("img/logo.png")); ?>'),
    'js width of letters': ('js', 'const wide=c=>c>=0xFE~~00&&c<=0xFE0F||c>=0xE0~~100&&c<=0xE01EF;module.exports=wide;'),
}


def rate(ext, text):
    r = E.new_result('')
    E.analyze_blob(r, 'x.' + ext, P(text).encode(), E.new_ctx(), 0)
    E.finalize(r)
    return r['score'], [x[1] for x in r['reasons']]


class Stash(unittest.TestCase):
    def test_found(self):
        for want, cases in ((S.PICTURE, PICTURE), (S.REGISTRY, REGISTRY), (S.UNSEEN, {'js': ('js', UNSEEN)})):
            for k, (ext, text) in cases.items():
                with self.subTest(k, want=want[:20]):
                    score, why = rate(ext, text)
                    self.assertEqual(why.count(want), 1)
                    self.assertGreaterEqual(score, 45)

    def test_ordinary_use(self):
        for k, (ext, text) in FINE.items():
            with self.subTest(k):
                self.assertEqual(S.signs(ext, P(text)), [])

    def test_a_large_file_does_not_take_long(self):
        for ext, text in (PICTURE['py with'], PICTURE['ps1 pixels'], FINE['js template'], ('js', 'a0=open(".png");' + ''.join('v%d=a0;' % i for i in range(60)) + 'eval(b);')):
            with self.subTest(ext):
                text = P(text)
                start = time.perf_counter()
                S.signs(ext, text * (2_000_000 // len(text)))
                self.assertLess(time.perf_counter() - start, 6)


if __name__ == '__main__':
    unittest.main()
