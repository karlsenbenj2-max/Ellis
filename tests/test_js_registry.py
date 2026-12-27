# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Changes of Windows that JavaScript, Lua and Python make without a command: the packages for the registry, the hosts file, shortcuts,
copies on USB sticks (apicalls.py). Short lines that are only rated, never run; '~~' splits telling words so that no antivirus takes
this file for what it describes."""
import time
import unittest

from tests import _env  # noqa: F401
from tests.test_start_up_ways import rate
import apicalls as A

CV = r'\\Software\\Micro~~soft\\Win~~dows\\Current~~Version'
REG = 'const Registry = require("winreg");\n'
KEY = lambda hive, key: 'const k = new Registry({ hive: Registry.%s, key: "%s" });\n' % (hive, key)
BAD = {
    'start with Windows out of temp (winreg)': ('js', REG + KEY('HKCU', CV + r'\\Ru~~n') + 'k.set("Update", Registry.REG_SZ, process.env.TEMP + "\\\\svc.exe", () => {});'),
    'start with Windows out of temp (regedit)': ('js', 'const regedit = require("regedit");\nregedit.putValue({"HKCU' + CV + r'\\Ru~~n' + '": {"Update": {value: path.join(process.env.APPDATA, "svc.exe"), type: "REG_SZ"}}}, cb);'),
    'defender off (winreg)': ('js', REG + KEY('HKLM', r'\\SOFT~~WARE\\Poli~~cies\\Micro~~soft\\Windows Defen~~der') + 'k.set("DisableAnti~~Spyware", Registry.REG_DWORD, "1", e => {});'),
    'defender off (regedit)': ('js', 'require("regedit").promisified.putValue({"HKLM\\\\SOFT~~WARE\\\\Poli~~cies\\\\Micro~~soft\\\\Windows Defen~~der": {"DisableAnti~~Spyware": {value: 1, type: "REG_DWORD"}}})'),
    'task manager (winreg, in one line)': ('js', REG + 'new Registry({key: "' + CV + r'\\Poli~~cies\\System", hive: Registry.HKCU}).set("DisableTask~~Mgr", "REG_DWORD", 1, function(){})'),
    'administrator prompt off (regedit)': ('js', 'regedit.putValue({\n  "HKLM' + CV + r'\\Poli~~cies\\System' + '": {\n    "Enable~~LUA": {\n      value: 0,\n      type: "REG_DWORD"\n    }\n  }\n}, function(e) {})'),
    'native package (native-reg)': ('js', 'const reg = require("native-reg");\nconst key = reg.openKey(reg.HKCU, "Software\\\\Micro~~soft\\\\Win~~dows\\\\Current~~Version\\\\Ru~~n", reg.Access.ALL_ACCESS);\nreg.setValueSZ(key, "Update", process.env.TEMP + "\\\\svc.exe");'),
    'registry-js': ('js', 'import { HKEY, RegistryValueType, setValue } from "registry-js";\nsetValue(HKEY.HKEY_CURRENT_USER, "SOFTWARE\\\\Micro~~soft\\\\Win~~dows\\\\Current~~Version\\\\Ru~~n", "Update", RegistryValueType.REG_SZ, process.env.TEMP + "\\\\svc.exe");'),
    'copies itself to USB': ('js', 'const fs=require("fs");\nfor (const d of "DEFGHIJ") { if (fs.existsSync(d + ":\\\\")) fs.copyFile~~Sync(process.execPath, d + ":\\\\photos.exe"); }'),
    'copies itself to USB (drivelist)': ('js', 'const drivelist=require("drivelist"),fs=require("fs");\ndrivelist.list().then(ds => ds.filter(d => d.isRemovable || d.isUSB).forEach(d => fs.copyFile~~Sync(process.argv[0], d.mountpoints[0].path + "\\\\photos.exe")));'),
    'security sites out of reach': ('js', 'const fs=require("fs");\nfs.appendFile~~Sync("C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\ho~~sts", "\\n127.0.0.1 www.virus~~total.com\\n127.0.0.1 malware~~bytes.com");'),
    'security sites out of reach (py)': ('py', 'with open(r"C:\\Windows\\System32\\drivers\\etc\\ho~~sts", "a") as f:\n    f.write("127.0.0.1 www.virus~~total.com\\n")\n    f.write("127.0.0.1 malware~~bytes.com\\n")'),
    'copies itself to USB (lua)': ('lua', 'for d in ("DEFGHIJ"):gmatch(".") do\n  local i = io.open(arg[0], "rb")\n  local o = io.open(d .. ":\\\\photos.lua", "wb")\n  o:write(i:read("*a"))\nend'),
    'start with Windows (lua, luacom)': ('lua', 'local sh = luacom.CreateObject("WScript.Shell")\nsh:RegWr~~ite("HKCU\\\\Software\\\\Micro~~soft\\\\Win~~dows\\\\Current~~Version\\\\Ru~~n\\\\Update", os.getenv("TEMP") .. "\\\\svc.exe")'),
    'start with Windows (py, win32com)': ('py', 'import win32com.client, os\nsh = win32com.client.Dispatch("WScript.Shell")\nsh.RegWr~~ite("HKCU\\\\Software\\\\Micro~~soft\\\\Win~~dows\\\\Current~~Version\\\\Ru~~n\\\\Update", os.getenv("TEMP") + "\\\\svc.exe")'),
    'shortcut to something hidden (py)': ('py', 'import win32com.client, os\nsh = win32com.client.Dispatch("WScript.Shell")\np = os.path.join(os.getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Start~~up", "svc.lnk")\ns = sh.CreateShort~~cut(p)\ns.Target~~Path = os.path.join(os.getenv("TEMP"), "svc.exe")\ns.save()'),
}
OK = {
    'starts itself with Windows (auto-launch)': ('js', 'const AutoLaunch = require("auto-launch");\nnew AutoLaunch({name: "MyApp", path: app.getPath("exe")}).enable();'),
    'starts itself with Windows (winreg)': ('js', REG + KEY('HKCU', CV + r'\\Run') + 'k.set("MyApp", Registry.REG_SZ, process.execPath, () => {});'),
    'own setting (winreg)': ('js', REG + KEY('HKCU', r'\\Software\\MyApp') + 'k.set("Theme", Registry.REG_SZ, "dark", cb);'),
    'own setting (regedit)': ('js', 'regedit.putValue({"HKCU\\\\Software\\\\MyApp": {"Theme": {value: "dark", type: "REG_SZ"}}}, cb)'),
    'reads what starts (winreg)': ('js', REG + KEY('HKCU', CV + r'\\Run') + 'k.values((e, items) => items.forEach(i => console.log(i.name, i.value)));'),
    'a map with set()': ('js', 'const m = new Map(); m.set("key", "value"); store.set("Update", process.env.TEMP + "\\\\a.exe");'),
    'backup to a drive': ('js', 'const fs=require("fs");\nfs.copyFileSync(path.join(os.homedir(), "a.doc"), "E:\\\\backup\\\\a.doc");'),
    'copies a program it built': ('js', 'fs.copyFileSync("build/app.exe", "dist/app.exe"); fs.copyFileSync(process.execPath, "dist/node.exe");'),
    'development hosts': ('js', 'fs.appendFileSync("C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts", "\\n127.0.0.1 myapp.test");'),
    'reads the hosts file (py)': ('py', 'with open(r"C:\\Windows\\System32\\drivers\\etc\\hosts") as f:\n    print([x for x in f if "malwarebytes.com" in x or "127.0.0.1" in x])'),
    'shortcut of its own (py)': ('py', 'import win32com.client, os, sys\nsh = win32com.client.Dispatch("WScript.Shell")\ns = sh.CreateShortcut(os.path.join(os.getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "MyApp.lnk"))\ns.TargetPath = sys.executable\ns.save()'),
    'copies a file (lua)': ('lua', 'local i = io.open("a.txt", "rb")\nlocal o = io.open("D:\\\\b.txt", "wb")\no:write(i:read("*a"))'),
}


class WithoutACommand(unittest.TestCase):
    def test_harmful_changes_are_found(self):
        for name, (ext, text) in BAD.items():
            with self.subTest(name):
                self.assertNotEqual(rate(ext, text)['level'], 'low')

    def test_everyday_changes_stay_low(self):
        for name, (ext, text) in OK.items():
            with self.subTest(name):
                r = rate(ext, text)
                self.assertEqual(r['level'], 'low', r['reasons'])

    def test_as_a_command(self):
        for text, want in ((KEY('HKCU', r'\\Software\\A') + 'k.set("B", Registry.REG_SZ, "c");', 'reg add "hkcu\\Software\\A" /v B /d c'),
                           ('regedit.putValue({"HKLM\\\\Software\\\\A": {"B": {value: 1, type: "REG_DWORD"}, C: {type: "REG_SZ", value: "d"}}})', 'reg add "hklm\\Software\\A" /v C /d d')):
            with self.subTest(text):
                self.assertIn(want, A.commands('js', REG + text))
        self.assertEqual(A.commands('js', REG + 'const m = new Map(); m.set("a", "b", "c");'), [])

    def test_hostile_texts_take_no_time(self):
        for text in ('putvalue(' + '{"HKCU\\\\a": {' * 20000, 'new Registry({hive: Registry.HKCU, key: "a"});' + '.set("a", R.REG_SZ, b)' * 60000, 'hive winreg new Registry({key:"a"});' + '.set(' * 200000,
                     'x.createshortcut(a)\ns.targetpath = ' * 20000, '\n'.join(f'let a{i} = a{i + 1} + a{i + 2}' for i in range(3000)) + '\nfs.copyfilesync(process.execpath, a1)'):
            for ext in ('js', 'lua', 'py'):
                with self.subTest(text[:30], ext=ext):
                    a = time.perf_counter()
                    A.commands(ext, text)
                    self.assertLess(time.perf_counter() - a, 5)


if __name__ == '__main__':
    unittest.main()
