/*
    SPDX-License-Identifier: GPL-3.0-or-later
    Copyright (C) 2026 Riza Karlsen

    ellis.yar  -  Ellis's file-based detection rules

    Signatures for the behaviours Ellis's scanner looks for. Each rule describes
    what a file does or contains, never who made it (see DETECTIONS.md).

    Design notes:
      * `filesize` guards keep the text/script rules off large binaries and cap
        scan cost.
      * Each rule carries a severity and MITRE ATT&CK ids, so a hit maps straight
        to a score and a technique.
      * The rules are tested only against harmless text fixtures. No live
        malware is used or kept in this project.

    Version: 1.1 (2026-12-06)
*/

private rule TextLike {
    // cheap gate: the text/script rules only look at small TEXT files - never at programs (MZ) or other
    // binaries (a zero byte early on), where these words turn up by chance inside libraries
    // UTF-16 text with its byte-order mark (how Windows PowerShell and Notepad save "Unicode") is text too; the
    // strings below are "ascii wide" so they match in it.
    condition:
        filesize < 4MB and uint16(0) != 0x5A4D and
        (uint16(0) == 0xFEFF or not (filesize >= 64 and for any i in (0..63) : (uint8(i) == 0)))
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
        $run_dl = /\b(iex|invoke-expression)\s*\(\s*[^\n]{0,200}(downloadstring|downloaddata|downloadfile|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient)/ nocase ascii wide
        // download ... | iex, on one line
        $dl_run = /(downloadstring|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient)[^\n]{0,300}\|\s*(iex|invoke-expression)\b/ nocase ascii wide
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
        $enc = /-[eE][nNcCoOdDeEmMaA]{0,15}\s+[A-Za-z0-9+\/]{40,}={0,2}/ ascii wide
        $ps  = "powershell" nocase ascii wide
        $ps2 = "pwsh" nocase ascii wide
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
        $c   = "certutil" nocase ascii wide
        $u1  = "-urlcache" nocase ascii wide
        $u2  = "-urlfetch" nocase ascii wide
        $u3  = "/urlcache" nocase ascii wide
        $f   = "http" ascii wide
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
        $b  = "bitsadmin" nocase ascii wide
        $t1 = "/transfer" nocase ascii wide
        $t2 = "/addfile" nocase ascii wide
        $h  = "http" ascii wide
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
        $win_r  = "Win+R" nocase ascii wide
        $win_r2 = "Windows+R" nocase ascii wide
        $paste1 = /press\s+ctrl\s*\+\s*v/ nocase ascii wide
        $paste2 = "paste the command" nocase ascii wide
        $verify = "I'm not a robot" nocase ascii wide
        $run    = "Run dialog" nocase ascii wide
        $hotkey = "#{Win}{r}" nocase ascii wide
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
        $wh1 = "discord.com/api/webhooks/" nocase ascii wide
        $wh2 = "discordapp.com/api/webhooks/" nocase ascii wide
        $wh3 = "api.telegram.org/bot" nocase ascii wide
        $t1  = "token" nocase ascii wide
        $t2  = "localStorage" nocase ascii wide
        $t3  = "passwords" nocase ascii wide
        $t4  = "Login Data" nocase ascii wide
        $t5  = "cookies" nocase ascii wide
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
        $m = "mshta" nocase ascii wide
        $h = "http" ascii wide
        $v = "vbscript:" nocase ascii wide
        $j = "javascript:" nocase ascii wide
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
        $s1 = "WScript.Shell" nocase ascii wide
        $s2 = "ADODB.Stream" nocase ascii wide
        $s3 = "MSXML2.XMLHTTP" nocase ascii wide
        $s4 = "WinHttp.WinHttpRequest" nocase ascii wide
        $r1 = ".Run" nocase ascii wide
        $r2 = ".Exec" nocase ascii wide
        $r3 = "SaveToFile" nocase ascii wide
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
        $ext  = "TargetMode=\"External\"" nocase ascii wide
        $http = "http" ascii wide
        $o1   = "attachedTemplate" nocase ascii wide
        $o2   = "oleObject" nocase ascii wide
        $o3   = "frame" nocase ascii wide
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
