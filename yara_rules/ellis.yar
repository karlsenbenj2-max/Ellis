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
        (uint16(0) == 0xFEFF or filesize < 64 or
         // UTF-16 saved without a byte-order mark: every second byte is zero from the start
         (uint8(0) != 0 and uint8(1) == 0 and uint8(2) != 0 and uint8(3) == 0 and uint8(4) != 0 and uint8(5) == 0) or
         // a stray zero byte or two does not make a script a binary; four or more in the first 64 bytes do
         not for 4 i in (0..63) : (uint8(i) == 0))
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
    // A help page that only says "press Win+R to open the Run dialog" is not a lure: the scam also tells you to paste.
    condition:
        TextLike and (any of ($paste*) or $verify) and (any of ($win_r*) or $run or $hotkey)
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
        // Two different signs of reading stored logins. The words "token" and "cookies" alone are in every bot and
        // CI script that posts to a webhook with its own token, so they do not count.
        $t2  = "localStorage" nocase ascii wide
        $t3  = "passwords" nocase ascii wide
        $t4  = "Login Data" nocase ascii wide
        $t5  = "cookies.sqlite" nocase ascii wide
        $t6  = "leveldb" nocase ascii wide
        $t7  = "Local State" nocase ascii wide
        $t8  = "wallet.dat" nocase ascii wide
        $t9  = "logins.json" nocase ascii wide
    condition:
        TextLike and any of ($wh*) and 2 of ($t*)
}

rule MSHTA_Remote_Script
{
    meta:
        description = "mshta.exe fetching and running a remote HTA/script"
        severity    = "high"
        mitre       = "T1218.005"
    strings:
        // mshta followed directly by what it should fetch or run (not the two words anywhere in one file)
        $cmd = /mshta(\.exe)?["']?\s+["']?(https?:|vbscript:|javascript:)/ nocase ascii wide
    condition:
        TextLike and $cmd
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
    // the whole chain: fetch (XMLHTTP/WinHttp), save with ADODB.Stream, run through WScript.Shell
    condition:
        TextLike and $s1 and $s2 and ($s3 or $s4) and $r3 and ($r1 or $r2)
}

rule Office_Remote_Template_Injection
{
    meta:
        description = "Office relationship loads an external template/object over HTTP when opened"
        severity    = "high"
        mitre       = "T1221"
        reference   = "Ellis engine.py analyze_zip .rels check"
    strings:
        $ext  = /TargetMode\s{0,5}=\s{0,5}["']External["']/ nocase ascii wide
        // the template/object relationship itself points at a web address or a network share ("http" alone is in
        // every xmlns line, and a template on a local drive is normal); either kind of quote, spaces round "=".
        // "mhtml:http://..." and "script:http://..." fetch the address behind the prefix just the same
        $rel1 = /(attachedTemplate|oleObject)["'][^>]{0,400}Target\s{0,5}=\s{0,5}["']((mhtml|script|scriptlet|url):){0,4}(https?:\/\/|ftp:\/\/|\\\\|file:\/\/[^\/])/ nocase ascii wide
        $rel2 = /Target\s{0,5}=\s{0,5}["']((mhtml|script|scriptlet|url):){0,4}(https?:\/\/|ftp:\/\/|\\\\|file:\/\/[^\/])[^>]{0,600}(attachedTemplate|oleObject)["']/ nocase ascii wide
    condition:
        TextLike and $ext and ($rel1 or $rel2)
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
        // the name must end there: "r.doc.scrollTop" is in every program with a web editor in it
        $e1  = /\.pdf\.exe([^a-z0-9_]|$)/ nocase
        $e2  = /\.jpg\.exe([^a-z0-9_]|$)/ nocase
        $e3  = /\.doc\.scr([^a-z0-9_]|$)/ nocase
        $e4  = /\.png\.exe([^a-z0-9_]|$)/ nocase
        $e5  = /\.txt\.vbs([^a-z0-9_]|$)/ nocase
        $e6  = /\.pdf\.lnk([^a-z0-9_]|$)/ nocase
        $e7  = /\.jpg\.scr([^a-z0-9_]|$)/ nocase
        $e8  = /\.docx\.exe([^a-z0-9_]|$)/ nocase
    condition:
        $mz at 0 and any of ($e*)
}
