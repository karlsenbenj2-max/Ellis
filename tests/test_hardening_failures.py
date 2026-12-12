# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Harden Windows says so when a step could not be applied, the removal of SMBv1 and PowerShell 2.0 included. The
script is only read and parsed here; the one part that is run uses stand-ins for the Windows commands, so nothing on
this PC is changed and no administrator rights are used."""
import os
import re
import subprocess
import unittest

from tests import _env
import hardening as H
import elevate as V

ALL = {k: True for k, *_ in H.HARDEN_ITEMS}


def powershell(script):
    exe = V.sys_exe(r'WindowsPowerShell\v1.0\powershell.exe') if hasattr(V, 'sys_exe') else 'powershell.exe'
    r = subprocess.run([exe, '-NoProfile', '-NonInteractive', '-Command', '-'], input=script, capture_output=True,
                       text=True, timeout=120, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return r.stdout


class Script(unittest.TestCase):
    def setUp(self):
        self.s = H.build_harden_script(ALL, _env.work_dir('hardfail'))

    def test_no_step_hides_its_failure(self):
        for line in self.s.splitlines():
            if 'Disable-WindowsOptionalFeature' in line:
                self.assertIn('-ErrorAction Stop', line)
        steps = [ln for ln in self.s.splitlines() if ln.startswith('try { ') and 'could not apply' in ln]
        self.assertGreaterEqual(len(steps), len(H.HARDEN_ITEMS) - 1)
        for ln in steps:
            self.assertIn('$failed++', ln)
            self.assertNotRegex(ln.split(' catch ')[0], r'SilentlyContinue \| Out-Null')
        self.assertIn("Remove-GFeature 'SMB1Protocol'", self.s)
        self.assertIn("Remove-GFeature 'MicrosoftWindowsPowerShellV2Root'", self.s)
        self.assertIn('could not be applied', self.s)

    @unittest.skipUnless(os.name == 'nt', 'needs Windows PowerShell')
    def test_the_script_is_valid_powershell(self):
        path = os.path.join(_env.work_dir('hardparse'), 'h.ps1')
        with open(path, 'w', encoding='utf-8-sig') as f:
            f.write(self.s)
        out = powershell("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                         f"{V.ps_quote(path)}, [ref]$null, [ref]$e); 'ERRORS=' + @($e).Count; $e | ForEach-Object {{ $_.Message }}")
        self.assertIn('ERRORS=0', out, out)

    @unittest.skipUnless(os.name == 'nt', 'needs Windows PowerShell')
    def test_feature_removal_reports_each_outcome(self):
        fn = re.search(r'function Remove-GFeature\(\$n\) \{.*?\n\}', H.HARDEN_COMMON, re.S).group(0)
        stand_ins = (
            "function Get-WindowsOptionalFeature { param([switch]$Online, $FeatureName, $ErrorAction) "
            "switch ($FeatureName) { 'Gone' { $null } 'Off' { @{ State = 'Disabled' } } default { @{ State = 'Enabled' } } } }\n"
            "function Disable-WindowsOptionalFeature { param([switch]$Online, $FeatureName, [switch]$NoRestart, $ErrorAction) "
            "if ($FeatureName -eq 'Refused') { throw 'Windows said no' } 'removed' }\n")
        path = os.path.join(_env.work_dir('hardrun'), 'stand-ins.txt')
        with open(path, 'w', encoding='utf-8-sig') as f:
            f.write(stand_ins + fn + "\n$failed = 0\nforeach ($n in 'Gone','Off','On','Refused') { "
                    "try { Remove-GFeature $n } catch { $failed++; Write-Host \"   could not apply: $_\" } }\n"
                    "Write-Host \"FAILED=$failed\"\n")
        out = powershell(f"& ([scriptblock]::Create((Get-Content -Raw -LiteralPath {V.ps_quote(path)})))")
        self.assertIn('not part of this Windows', out)
        self.assertIn('already removed', out)
        self.assertIn('could not apply: Windows said no', out)
        self.assertIn('FAILED=1', out)


if __name__ == '__main__':
    unittest.main()
