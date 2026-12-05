/*
    ellis_rules.yar  -  file-based detection rules (blue-team lab)

    Reusable, tool-agnostic signatures for the behaviours Ellis's scanner cares
    about. Every rule is exercised by ../run_tests.py against harmless fixture
    files in ../samples (true positives) and deliberate near-misses (no false
    positives).

    Design notes:
      * `filesize` guards keep the text/script rules off large binaries and cap
        scan cost - the same discipline a production ruleset uses.
      * Each rule carries severity + MITRE ATT&CK ids so a consumer (Ellis, or a
        SIEM/EDR) can map a hit straight to a score and a technique.
      * All test fixtures are INERT TEXT (and one 2-byte 'MZ' stub). No EICAR,
        nothing executable - running the lab never trips a real antivirus.

    Author:  Ellis detection lab
    Version: 1.1 (2026-12-06)
    License: MIT
*/

private rule TextLike {
    // cheap gate: the text/script rules only look at small TEXT files - never at programs (MZ) or other
    // binaries (a zero byte early on), where these words turn up by chance inside libraries
    condition:
        filesize < 4MB and uint16(0) != 0x5A4D and
        not (filesize >= 64 and for any i in (0..63) : (uint8(i) == 0))
}

rule PowerShell_Download_And_Execute
{
    meta:
        description = "PowerShell that downloads content and immediately runs it (download cradle)"
        severity    = "medium"   // Ellis's own script checks score this too; medium avoids counting it twice
        mitre       = "T1059.001, T1105"
        reference   = "Ellis engine.py analyze_script_text heuristic"
        overlaps    = "downloads something from the internet and runs it"   // Ellis check with the same meaning
    strings:
        // IEX (...download...)  /  Invoke-Expression (...download...): the download is wrapped in the call
        $run_dl = /\b(iex|invoke-expression)\s*\(\s*[^\n]{0,200}(downloadstring|downloaddata|downloadfile|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient)/ nocase
        // download ... | iex, on one line
        $dl_run = /(downloadstring|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient)[^\n]{0,300}\|\s*(iex|invoke-expression)\b/ nocase
    condition:
        TextLike and any of them
}

rule Encoded_PowerShell_Command
{
    meta:
        description = "PowerShell launched with a base64 -EncodedCommand payload"
        severity    = "high"
        mitre       = "T1027, T1059.001"
    strings:
        // -e / -enc / -encodedcommand (abbreviation-tolerant) followed by base64
        $enc = /-[eE][nNcCoOdDeEmMaA]{0,15}\s+[A-Za-z0-9+\/]{40,}={0,2}/
        $ps  = "powershell" nocase
        $ps2 = "pwsh" nocase
    condition:
        TextLike and ($ps or $ps2) and $enc
}

rule Certutil_LOLBin_Download
{
    meta:
        description = "certutil.exe abused to download a remote file (living-off-the-land)"
        severity    = "high"
        mitre       = "T1105, T1140"
    strings:
        $c   = "certutil" nocase
        $u1  = "-urlcache" nocase
        $u2  = "-urlfetch" nocase
        $u3  = "/urlcache" nocase
        $f   = "http"
    condition:
        TextLike and $c and any of ($u*) and $f
}

rule BITSAdmin_Download
{
    meta:
        description = "bitsadmin used to transfer a remote file (LOLBin download)"
        severity    = "high"
        mitre       = "T1105, T1197"
    strings:
        $b  = "bitsadmin" nocase
        $t1 = "/transfer" nocase
        $t2 = "/addfile" nocase
        $h  = "http"
    condition:
        TextLike and $b and any of ($t*) and $h
}

rule ClickFix_RunMRU_Lure
{
    meta:
        description = "ClickFix social-engineering page telling the user to paste a command into Run/terminal"
        severity    = "high"
        mitre       = "T1204, T1059"
        reference   = "Ellis engine.py ClickFix heuristic"
    strings:
        $win_r  = "Win+R" nocase
        $win_r2 = "Windows+R" nocase
        $paste1 = /press\s+ctrl\s*\+\s*v/ nocase
        $paste2 = "paste the command" nocase
        $verify = "I'm not a robot" nocase
        $run    = "Run dialog" nocase
        $hotkey = "#{Win}{r}" nocase
    condition:
        TextLike and 2 of them
}

rule Discord_Webhook_Exfil
{
    meta:
        description = "Discord/Telegram webhook URL alongside credential/token-grab strings (infostealer)"
        severity    = "critical"
        mitre       = "T1567, T1555"
        reference   = "Ellis engine.py check_jar_classes webhook check"
    strings:
        $wh1 = "discord.com/api/webhooks/" nocase
        $wh2 = "discordapp.com/api/webhooks/" nocase
        $wh3 = "api.telegram.org/bot" nocase
        $t1  = "token" nocase
        $t2  = "localStorage" nocase
        $t3  = "passwords" nocase
        $t4  = "Login Data" nocase
        $t5  = "cookies" nocase
    condition:
        TextLike and any of ($wh*) and any of ($t*)
}

rule MSHTA_Remote_Script
{
    meta:
        description = "mshta.exe fetching and running a remote HTA/script"
        severity    = "high"
        mitre       = "T1218.005"
    strings:
        $m = "mshta" nocase
        $h = "http"
        $v = "vbscript:" nocase
        $j = "javascript:" nocase
    condition:
        TextLike and $m and ($h or $v or $j)
}

rule WScript_Stream_Dropper
{
    meta:
        description = "VBS/JS dropper: WScript.Shell + ADODB.Stream writing and running a payload"
        severity    = "high"
        mitre       = "T1059.005, T1059.007, T1105"
    strings:
        $s1 = "WScript.Shell" nocase
        $s2 = "ADODB.Stream" nocase
        $s3 = "MSXML2.XMLHTTP" nocase
        $s4 = "WinHttp.WinHttpRequest" nocase
        $r1 = ".Run" nocase
        $r2 = ".Exec" nocase
        $r3 = "SaveToFile" nocase
    condition:
        TextLike and 2 of ($s*) and any of ($r*)
}

rule Office_Remote_Template_Injection
{
    meta:
        description = "Office relationship loads an external template/object over HTTP when opened"
        severity    = "high"
        mitre       = "T1221"
        reference   = "Ellis engine.py analyze_zip .rels check"
    strings:
        $ext  = "TargetMode=\"External\"" nocase
        $http = "http"
        $o1   = "attachedTemplate" nocase
        $o2   = "oleObject" nocase
        $o3   = "frame" nocase
    condition:
        TextLike and $ext and $http and any of ($o*)
}

rule Double_Extension_Executable
{
    meta:
        description = "Windows program (MZ) carrying a document/image double-extension lure in its name marker"
        severity    = "high"
        mitre       = "T1036.007"
        reference   = "Ellis engine.py analyze_blob LOOKS_HARMLESS disguise check"
    strings:
        $mz  = { 4D 5A }                       // 'MZ' at offset 0
        $e1  = ".pdf.exe"  nocase
        $e2  = ".jpg.exe"  nocase
        $e3  = ".doc.scr"  nocase
        $e4  = ".png.exe"  nocase
        $e5  = ".txt.vbs"  nocase
        $e6  = ".pdf.lnk"  nocase
        $e7  = ".jpg.scr"  nocase
        $e8  = ".docx.exe" nocase
    condition:
        $mz at 0 and any of ($e*)
}
