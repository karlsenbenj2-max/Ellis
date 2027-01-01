# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rates code that is being run: the text PowerShell reports (pslog.py), a PowerShell command, and a script file a command
was started with. A text gets here because it runs, so what it does counts more than in a file that merely lies on the disk.

The rules of engine.py come first. RULES adds what second stages of an attack do and files are not searched for. They were
tried on about 6,500 harmless blocks and script files; the only ones they hit really do download a program and run it.

Python's re holds up every other thread of Ellis for as long as one search takes. So no search here gets more than WINDOW
letters, and no pattern may take longer than a moment for them, whatever they are (tests/test_code_rules.py)."""
import bisect
import ctypes
import hashlib
import html
import itertools
import os
import re
import time

import engine as E

# '~~' splits telling words, so that no antivirus takes this file for what it describes. It is taken out when the rules are read.


def _c(x): return x.replace('~~', '')
def N(*p, first=0): return E.Near(*[_c(x) if isinstance(x, str) else x for x in p], first=first)      # first: the rarest (speed only)
def R(x): return _c(x)
def both(a, b): return E._both(_c(a), _c(b))
def near(gap, *p, order=()):
    """These in any order, each at most `gap` letters behind the last one. (The rarest is named first; `order`: two of them,
    by number, of which the one has to stand before the other.)"""
    return tuple(N(*sum(((x, (gap, 'any')) for x in q), ())[:-1], first=q.index(p[0])) for q in itertools.permutations(p)
                 if not order or q.index(p[order[0]]) < q.index(p[order[1]]))


class Every(E.Near):
    """All of these, anywhere in the text."""
    def __init__(self, *parts):
        self.parts = [re.compile(_c(x)) for x in parts]

    def search(self, t, seen=None):
        return all(E.present(x, t, seen) for x in self.parts)


class Line(Every):
    """These one after the other in one line, and nothing of `but` in that line."""
    def __init__(self, *parts, but='(?!)', end=r'\n'):
        super().__init__(*parts)
        self.but, self.end = re.compile(_c(but)), re.compile(end)

    def search(self, t, seen=None):
        def follow(line):
            at = 0
            for rx in self.parts:
                m = rx.search(line, at)
                if not m:
                    return False
                at = m.end()
            return not self.but.search(line)
        return super().search(t, seen) and any(follow(x) for x in self.end.split(t))


class Same(Every):
    """A name (group 1) in one place, and the same name at most `gap` letters behind it in the other; all of `also` anywhere.
    Every place is looked for once and the two lists are joined by the name. As one pattern with the name repeated at its end
    this took a second for a text full of the first part, which harms nobody but blinded Ellis for that long."""
    def __init__(self, a, gap, b, *also):
        super().__init__(a, b, *also)
        self.gap = gap

    def search(self, t, seen=None):
        if not super().search(t, seen):
            return False
        ends = {}
        for m in self.parts[0].finditer(t):
            ends.setdefault(m[1], []).append(m.end())
        for m in self.parts[1].finditer(t):
            at = ends.get(m[1], ())
            i = bisect.bisect_right(at, m.start())
            if i and m.start() - at[i - 1] <= self.gap:
                return True
        return False


def group_names(*sids):
    """What Windows calls these groups on this PC (it translates the names), ready for a pattern."""
    out = []
    try:
        adv, k32 = ctypes.WinDLL('advapi32'), ctypes.WinDLL('kernel32')
        for text in sids:
            sid, name, domain = ctypes.c_void_p(), ctypes.create_unicode_buffer(300), ctypes.create_unicode_buffer(300)
            n, m, kind = ctypes.c_ulong(300), ctypes.c_ulong(300), ctypes.c_ulong()
            if adv.ConvertStringSidToSidW(ctypes.c_wchar_p(text), ctypes.byref(sid)):
                if adv.LookupAccountSidW(None, sid, name, ctypes.byref(n), domain, ctypes.byref(m), ctypes.byref(kind)) and name.value:
                    out.append(re.escape(name.value.lower()))
                k32.LocalFree(sid)
    except (AttributeError, OSError):                                   # not on Windows
        pass
    return out


L, A, ALL = (300, 'line'), (600, 'any'), E._ALL
LINE = (200, 'line')
AMP = r'(?:^|[\n;{(])' + E._INDENT + '&'                                # & where a command starts
IEX = r'\bi~~ex\b|invoke-exp~~ression|\[script~~block\]::create|newscript~~block\(|\.invoke~~script\('
WRITE = (r'(?:set|new)-item(?:pro~~perty)?\b|\breg(?:\.exe)?["\']?\s+(?:add|import)\b|\.set~~value\(|::set~~value\(|'
         r'\.set(?:string|dword|expandedstring)~~value\(|\.reg~~write\b')
# ("sense" is a word of its own as well, and part of the names of other products: only where the name of a service stands)
AV = (r'(?:\b(?:win~~defend|wdnis~~svc|wdfil~~ter|wdbo~~ot|securityhealth~~service|wsc~~svc|mps~~svc)|(?:(?<=["\',=(:])|(?<=, )|(?<=(?:stop|name|vice) )|'
      r'(?<=delete )|(?<=config )|(?<=-force ))sen~~se(?=["\'),;\s|]|$))\b')
AVP = r'\b(?:msmp~~eng|msse~~nse|nis~~srv|securityhealth~~service|sentinel~~agent|cs~~falcon\w*|mbam~~service|avp|ek~~rn|bdser~~vicehost)\b'
SPARED = r'-not(?:in|match|like|contains)\b|-(?:ne|cne|ine)\b'          # ...is what a list of names to leave alone comes after
SECRET = r'["\'\\/]\.ss~~h\b(?![^\s"\']{0,80}\.pub\b)|["\'\\/]\.a~~ws\b|\bid_~~rsa\b(?!\.pub\b)'
TOKENS = r'(?:\.npm~~rc|\.git-creden~~tials|\.pypi~~rc|\.kube[\\/]con~~fig|\.docker[\\/]con~~fig)\b'
# (?=\s): the option may be the first one. curl -f alone only means "fail". (Not past the next curl, which is looked at itself: a text
# full of that word would be read 200 times over. SCRIPTED does the same.)
CURL_SEND = r'\bcurl(?:\.exe)?["\']?(?=\s)(?:[^\nc]|c(?!url\b)){0,200}?\s-(?:(?:t|d|-form|-upload-file|-data\S{0,10})\s|f\s{1,5}["\']?\w{1,40}=)'
# The sign-ins that Windows keeps: the folders they lie in, and the function that hands over all of them
SIGN_INS = (r'appdata[^\n]{0,80}?[\\/"\']micro~~soft(?:[\\/]{1,4}|["\'],\s{0,3}["\'])(?:prot~~ect|creden~~tials|va~~ult)\b|'
            r'\bcre~~denumerate[aw]?\s{0,3}\(')
WEBHOOK = r'disc~~ord(?:app)?\.com/api/web~~hooks|api\.tele~~gram\.org/bot'
SEND = (r'upload~~(?:file|data|string|values)|\.post~~async\(|\.send~~async\(|\.sendmail~~message|send-mail~~message|-method[\s:]{1,6}["\']?p(?:o~~s|u~~)t\b|'
        r'-in~~file\b|') + CURL_SEND
# Where the keys of cloud services lie, and those of other services: a thief takes several, a tool only the one it needs
CLOUD_KEYS = r'[\\/]?\.a~~ws[\\/]{1,2}(?:creden~~tials|con~~fig)\b|["\'\\/]\.a~~ws["\']'
OTHER_KEYS = r'\bid_(?:~~rsa|~~ed25519)\b(?!\.pub\b)|["\'\\/]\.ss~~h["\']|\.git-creden~~tials\b|\.np~~mrc\b|\.pyp~~irc\b|\.kube[\\/]{1,2}con~~fig\b|\.docker[\\/]{1,2}con~~fig\b'
# An address on the internet that is only a number, and not the PC itself or one at home
PUBLIC_IP = (r'(?<![\d.])(?!(?:0|10|127|255)\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])')
# What stands here is an address of this PC or of the own network, written out to its end (not one with an @ and another name behind it)
OWN_NET = (r'(?:(?:10|127)(?:\.\d{1,3}){3}|(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2}|localhost|(?:[\w-]{1,60}\.){1,6}(?:local|lan|internal))'
           r'(?::\d{1,5})?(?=[/"\'\s;,]|$)')
ITSELF = r'%~?[a-z]{0,6}0\b|\$pscommand~~path|\$myinvocation\.mycommand\.(?:path|definition)|scriptfull~~name'
IFEO = r'image file exec~~ution options\\{1,2}'
AT_SIGN_IN = r'(?:set~~hc|util~~man|osk|magnify|narrator|displayswitch|atbroker)\.exe'      # what the buttons of the sign-in screen start
WALLET = (r'\\exo~~dus\\|exodus\.wal~~let|\\elec~~trum\\wal~~lets|\\ether~~eum\\keystore|\\ato~~mic\\|\\led~~ger live|\\coin~~omi\\|'
          r'nkbihfbeogaeaoehlefnkodbefgpgknn')
WINAPI = r'virtual~~alloc(?:ex)?\b|write~~processmemory|create~~remotethread|ntunmapview~~ofsection|queueuser~~apc|rtlmove~~memory'
WINAPI2 = r'create~~thread\b|create~~remotethread|ntunmapview~~ofsection|queueuser~~apc|resume~~thread|getdelegatefor~~functionpointer|virtual~~protect'
RUNKEY = r'current~~version\\{1,2}ru~~n(?:once)?\b'
SCRIPTED = (r'(?:\b(?:power~~shell|pwsh)(?:\.exe)?["\']?\s(?:[^\np]|p(?!wsh\b|ower~~shell\b)){0,200}?(?:-w[a-z]*\s{1,5}["\']?h|-e[nc][a-z]*\s{1,5}[a-z0-9+/=$]{8}|\bby~~pass\b)|\bms~~hta\b|\bw~~script\b(?!\.(?:shell|network|echo|sleep|quit|createobject|arguments)\b))')
LOOSE = E._LOOSE + r'\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta|lnk)\b'
POOR = SCRIPTED + '|' + LOOSE                                           # a hidden script, or a program where any program can write
COPIES = r'copy-item|compress-arc~~hive|\bcopy\b|\bcp\b|readallbytes'
FILES = r'get-child~~item|\bgci\b|enumerate~~files|getfiles'
PAUSE = r'start-sl~~eep|thread\]::sl~~eep'
# the folders of LOOSE, asked of Windows in VBScript, JScript or a macro
ASKED_FOLDER = r'\b(?:expandenvironment~~strings|environ\$?|special~~folders)\s?\(\s?["\']%?(?:(?:local)?app~~data|te?mp|public|program~~data)%?["\']\s?\)'
VARIABLE = r'\s*["\']?(\$\w{1,40})\b'
ADMINS = '|'.join(['administrators', 's-1-5-32-544'] + group_names('S-1-5-32-544'))
REMOTE = '|'.join(['administrators', 'remote desktop users'] + group_names('S-1-5-32-544', 'S-1-5-32-555'))
BACKUPS = r'\b(?:v~~ss|vee~~am\w*|acro~~nis\w*|sqlwri~~ter|backup~~exec\w*'
STOPS = r'stop-ser~~vice|\bnet1?(?:\.exe)?\s+stop\b'
# Many keys asked for one after the other: a hot key is only one
KEYS = r'(?:\.\.\s{0,3}|-l[et]\s{1,3}|<=?\s{0,3})(?:90|127|1[6-9]\d|2[0-5]\d|0x[5-9a-f][0-9a-f])\b'
SECURITY_SITES = (r'\b(?:virus~~total|malware~~bytes|kasper~~sky|bit~~defender|avast|avg|eset|sophos|mcafee|norton|symantec|hybrid-analysis|bleepingcomputer)'
                  r'\.(?:com|org|net|ru)\b|\bdefinition~~updates\.microsoft|\bwdcp\.microsoft')
# CopyFromScreen between the brackets of a loop, not behind a loop that only waits for a window
SHOTS = (r'(?:\b(?:while|for)\s{0,5}\((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\))*\)){0,200}\)|\bdo|\.\.\s{0,3}\d{2,9}\s{0,3}\|\s{0,3}(?:%|foreach-object))'
         r'\s{0,5}\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\}){0,1500}?copyfrom~~screen')

# Programs started without end, and without waiting for one of them. In every language only a loop that does nothing else: one that
# waits, asks or decides is how a watchdog, a menu or a setup is written. The words "wait" and "true" (of Run) mean that it waits.
_SELF = r'%~?[a-z]{0,6}0'
_BAT_START = r'@?st~~art(?:-process)?\s(?![^\n&]{0,200}wait)[^\n&]{0,200}+[\r\n&)]{1,5}\s{0,20}'
_BAT_ELSE = r'@?(?:echo|title|color|cls|rem|md|mkdir)\b[^\n&]{0,200}+[\r\n&]{1,5}\s{0,20}'
_PS_START = r'(?:start-pro~~cess|saps|start|invoke-item|ii)\s(?![^\n;{}]{0,300}wait)[^\n;{}]{1,300}+(?:[\n;]\s{0,20}|(?=\}))'
_PS_LOOP = r'\{\s{0,20}(?:' + _PS_START + r'){1,8}\}'
_VB_START = (r'(?:call\s{1,3})?(?:\w{1,30}|createob~~ject\(\s?"[\w.]{1,40}"\s?\))\.(?:run|shellexec~~ute|exec)\b(?![^\n]{0,300},\s{0,3}true)'
             r'(?:[^\n:]|:(?=[\\/])){1,300}+[\r\n:]\s{0,20}')
_JS_START = (r'(?:(?:\w{1,30}|new activexob~~ject\([^()\n]{1,60}\))\.(?:run|shellexec~~ute)\(\s{0,3}(?=["\'`]|wscript\.)|'
             r'(?:(?:cp|child_pro~~cess|require\(["\'](?:node:)?child_pro~~cess["\']\))\.|(?<![\w.]))(?:spawn|exec|execfile|fork)\(\s{0,3}(?=["\'`]|process\.|__filename))'
             r'(?![^\n;{}]{0,300},\s{0,3}true)[^\n;{}]{1,300}+[\n;]{0,2}\s{0,20}')
_PY_START = (r'(?:os\.fork\(|os\.startfile\(|os\.spawn\w{1,3}\(\s{0,3}os\.p_nowait|(?:subprocess\.)?popen\(|webbrowser\.open\w{0,8}\(|os\.system\(\s{0,3}f?["\']start\s)'
             r'(?![^\n]{0,300}(?:wait\b|communicate|returncode))[^\n]{0,300}+')
_EVER = r'(?:\$?true|1|!0|1\s?(?:-eq|==)\s?1)'
ENDLESS = (
    R(r'(?:^|[\r\n&(])[ \t]{0,20}' + _SELF + r'[ \t]{0,3}\|[ \t]{0,3}' + _SELF + r'\b'),
    # :a / start "" "%~f0" / goto a. (Jumping to somewhere below is a setup that starts itself once more, as an administrator)
    Same(r'(?:^|[\r\n&])[ \t]{0,20}:(\w{1,30})\b', 2_000, r'\bst~~art(?:-process)?\s[^\n&]{0,40}' + _SELF + r'"?[^\n&]{0,20}[\r\n&]{1,5}\s{0,20}(?:' + _BAT_ELSE + r'){0,3}goto\s{1,3}:?(\w{1,30})\b'),
    R(r'(?:^|[\r\n&])[ \t]{0,20}:(\w{1,30})[ \t]{0,5}[\r\n&]{1,5}\s{0,20}(?:' + _BAT_ELSE + r'){0,5}(?:' + _BAT_START + r'){1,8}(?:' + _BAT_ELSE + r'){0,5}goto\s{1,3}:?\1\b'),
    R(r'(?:^|[\r\n&])[ \t]{0,20}(?:st~~art(?:-process)?\s[^\n&()]{0,40}' + _SELF + r'"?[^\n&()]{0,20}(?:[\r\n&]{1,5}\s{0,20}|\Z)){2}'),
    R(r'\bfor\s{1,3}/l\s{1,3}%{1,2}\w\s{1,3}in\s{0,3}\(\s{0,3}-?\d{1,9}\s{0,3}[,\s]\s{0,3}0\s{0,3}[,\s]\s{0,3}-?\d{1,9}\s{0,3}\)\s{0,3}do\s{0,3}[@(]{0,2}\s{0,3}'
      r'st~~art(?:-process)?\s(?![^\n]{0,300}(?:wait|timeout|ping|exit))'),
    R(r'\b(?:while\s{0,3}\(\s{0,3}' + _EVER + r'\s{0,3}\)|for\s{0,3}\(\s{0,3};\s{0,3};\s{0,3}\))\s{0,20}' + _PS_LOOP),
    R(r'\bdo\s{0,20}' + _PS_LOOP + r'\s{0,20}while\s{0,3}\(\s{0,3}' + _EVER + r'\s{0,3}\)'),
    R(r'(?:^|[\n;])\s{0,20}(?:start-pro~~cess\s[^\n;{}]{0,200}?\$(?:pscommandpath|myinvocation\.mycommand)[^\n;{}]{0,100}+(?:[\n;]\s{0,20}|\Z)){2}'),
    R(r'\bdo[ \t]{0,3}[\r\n:]\s{0,20}(?:' + _VB_START + r'){1,8}loop\b(?!\s{1,3}(?:while|until))'),
    R(r'\bwhile\s{1,3}\(?(?:true|1)\)?[ \t]{0,3}[\r\n:]\s{0,20}(?:' + _VB_START + r'){1,8}wend\b'),
    Every(r'(?:run|exec~~ute|spawn|exec|execfile|fork)\(', R(r'\b(?:while\s{0,3}\(\s{0,3}' + _EVER + r'\s{0,3}\)|for\s{0,3}\(\s{0,3};\s{0,3};\s{0,3}\))\s{0,20}(?:\{\s{0,20}(?:' + _JS_START + r'){1,8}\}|' + _JS_START + ')')),
    R(r'\bwhile\s{0,3}\(?\s{0,3}(?:true|1)\s{0,3}\)?\s{0,3}:[ \t]{0,5}' + _PY_START),
    R(r'\bwhile\s{0,3}\(?\s{0,3}(?:true|1)\s{0,3}\)?\s{0,3}:[ \t]{0,5}\r?\n([ \t]{1,40})' + _PY_START + r'(?:\n\1' + _PY_START + r'){0,8}(?!\n\1\S)'),
)
# Where somebody who records keys puts them
KEEPS = (r'append~~all|writeall~~|streamwr~~iter|filestr~~eam|\.write(?:line|async)?\(|\.append\(|\.send\(|smtpcl~~ient|upload~~(?:file|data|string|values)|post~~async|'
         r'add-cont~~ent|set-cont~~ent|out-f~~ile|tounic~~ode|\+=\s{0,3}\(?\(?(?:keys|char)\)')
# (points, reason, pattern as in engine.SCRIPT_RULES). A reason can stand here twice, the one with more points first.
# Remove-Item with the folder as its own argument: not one that a later command of the same line names, or a part of a longer path
DELETES = r'\bremove-item\b[^\n;|(){}]{0,200}?["\'\s,]'
ONLY_SOME, ONE = r'-whatif|-(?:include|filter)\s{1,3}["\']?[^\s"\']{0,40}\.\w', r'[\n;|]'
RULES = [
    (45, 'switches off parts of Microsoft Defender, or tells it to skip files', (
        N(r'\bdisable(?:realtime~~monitoring|ioav~~protection|behavior~~monitoring|blockat~~firstseen|script~~scanning|archive~~scanning|intrusionprevention~~system)["\']?\s*=\s*["\']?(?:\$true|1)\b', ALL, r'set-mp~~preference|msft_mp~~preference'),
        # the same as plain options. A folder of its own that a developer leaves out is weaker (engine.SCRIPT_RULES)
        N(r'\bset-mp~~preference\b', LINE, r'\s-disable(?:realtime~~monitoring|ioav~~protection|behavior~~monitoring|blockat~~firstseen|script~~scanning|intrusionprevention~~system)[\s:]{1,5}["\']?(?:\$true|1)\b', first=1),
        N(r'\b(?:add|set)-mp~~preference\b', LINE, r'\s-exclusion~~path[\s:]{1,5}[^\n;|]{0,300}?(?<![\w\\/.$:-])["\']?(?:[a-z]:[\\/]?|(?:%(?:systemdrive|systemroot|windir)%|\$env:(?:systemdrive|systemroot|windir))[\\/]?|'
          r'(?:%(?:temp|tmp|appdata|localappdata|userprofile|public|programdata)%|\$env:(?:temp|tmp|appdata|localappdata|userprofile|public|programdata)|\$home)[\\/]?|[a-z]:\\(?:users(?:\\public)?|programdata|windows(?:\\(?:temp|system32))?)[\\/]?)["\']?(?=[\s,;|)"\']|$)', first=1),
        N(r'\b(?:add|set)-mp~~preference\b', LINE, r'\s-exclusion~~extension[\s:]{1,5}[^\n;|]{0,200}?(?<![\w])\.?(?:exe|dll|scr|ps1|bat|cmd|vbs|js|hta|\*)(?![\w])', first=1),
        N(r'\b(?:add|set)-mp~~preference\b', LINE, r'\s-exclusion~~process[\s:]{1,5}[^\n;|]{0,200}?\b(?:power~~shell|pwsh|cmd|w~~script|c~~script|ms~~hta|rundll~~32|regsvr~~32|explorer|svc~~host)(?:\.exe)?\b', first=1),
    ) + both(r'\bexclusion~~(?:path|process|extension|ipaddress)["\']?\s*=', r'(?:add|set)-mp~~preference|msft_mp~~preference')),
    (45, 'stops or disables a security service of Windows', (
        N(r'stop-ser~~vice|\bsc(?:\.exe)?["\']?\s+(?:stop|delete)\s|\bnet1?(?:\.exe)?\s+stop\s|remove-ser~~vice', LINE, AV, first=1),
        N(r'set-ser~~vice', LINE, AV, LINE, r'dis~~abled'), N(r'set-ser~~vice', LINE, r'dis~~abled', LINE, AV),
        N(r'\bsc(?:\.exe)?["\']?\s+config\s', LINE, AV, LINE, r'dis~~abled', first=1),
        # the service first and the act behind a bar (not in the next command, which is about another service)
        Line(AV, r'\|\s*(?:%\s*\{\s*)?(?:(?:stop|remove)-ser~~vice|set-ser~~vice[^\n|;]{0,80}dis~~abled|invoke-(?:cim|wmi)~~method[^\n|;]{0,60}(?:stopser~~vice|changestart~~mode))', end='[\\n;]'),
        N(r'\\services\\{1,2}(?:win~~defend|wdnis~~svc|wdfil~~ter|sen~~se|mps~~svc)', LINE, r'\bstart\b', LINE, r'\b4\b'),
        N(r'["\'](?:win~~defend|wdnis~~svc|sen~~se)["\']', (400, 'any'), r'stop-ser~~vice\s+[^\n;|]{0,20}\$|set-ser~~vice\s+[^\n;|]{0,60}dis~~abled'))),
    (45, 'unloads the driver a security program watches files with', R(r'\bflt~~mc(?:\.exe)?["\']?\s+unload\s')),
    (45, 'tells Microsoft Defender to allow threats', N(r'set-mp~~preference', L, r'threatdefault~~action[\s:]{1,20}["\']?(?:al~~low|6|noaction|9)\b')),
    (45, 'stops Windows from recording what PowerShell runs', R(r'psetwlog~~provider|etwevent~~write\b')),
    (45, 'removes the virus definitions of Microsoft Defender', N(r'mpcmd~~run', (400, 'any'), r'-remove~~definitions')),
    (45, 'takes Microsoft Defender or its lists out of Windows', (
        N(WRITE, L, r'windows def~~ender\\{1,2}excl~~usions', first=1),
        N(r'disable-(?:feature|windowsoptionalfeature)|uninstall-windowsfeature', LINE, r'windows-def~~ender'),
        N(r'sechealth~~ui', L, r'remove-appx'), N(r'remove-appx', L, r'sechealth~~ui'),
        N(WRITE, L, r'vulnerabledriverblock~~listenable\b[^\n]{0,30}?\b0\b', first=1))),
    (45, 'switches off the firewall, the administrator prompt or the script log', (
        N(WRITE, L, r'enable~~lua\b[^\n]{0,30}?\b0(?:x0+)?\b', first=1), N(WRITE, L, r'consentprompt~~behavioradmin\b[^\n]{0,30}?\b0(?:x0+)?\b', first=1),
        N(WRITE, L, r'smartscreen~~enabled\b[^\n]{0,30}?["\']?\b(?:off|0)\b', first=1),
        N(r'netsh\s+(?:adv)?fire~~wall\s+set', LINE, r'\b(?:off|disable)\b'),
        N(r'set-netfirewall~~profile', L, r'-enabled[\s:]{1,20}["\']?(?:\$?false|0)\b'),
        N(WRITE, L, r'enablescriptblock~~logging\b[^\n]{0,30}?\b0(?:x0+)?\b', first=1))),
    (45, 'ends the processes of a security program', (
        N(r'stop-pro~~cess|task~~kill|\.kill\(', LINE, AVP),
        # (a game booster names it among the programs it leaves alone)
        N(r'(?:^|[\n|;{(])(?:(?!' + SPARED + r')[^\n|;{(]){0,400}?' + AVP, LINE, r'stop-pro~~cess|task~~kill|\.kill\(', first=1))),
    (45, 'blocks a security program in the firewall', (
        N(r'new-netfirewall~~rule|advfire~~wall\s+firewall\s+add', L, AVP, L, r'block'), N(r'new-netfirewall~~rule|advfire~~wall\s+firewall\s+add', L, r'block', L, AVP))),
    # (with something that writes: whoever looks for such lines in the file only reads it)
    (45, 'keeps security sites from being reached', near(600, r'drivers\\{1,2}etc\\{1,2}ho~~sts\b', r'\b(?:0\.0\.0\.0|127\.0\.0\.1)\b', SECURITY_SITES,
        r'\b(?:add|set)-cont~~ent\b|\b(?:ac|sc)\s|out-fi~~le\b|tee-ob~~ject\b|>{1,2}\s{0,3}["\']?(?:%|\$|\w:\\)|\.write(?:line|lines|text|async)?\b|append(?:all|file)|write(?:all|file)|stre~~amwriter|\bcopy\b')),
    # Not the backup jobs that delete their own old copies: those say how many or how old
    (45, 'deletes backups or switches off System Restore', (
        Line(r'wb~~admin', r'delete\s+(?:systemstate~~backup|back~~up|cata~~log)', but=r'-keepversions:\s?[1-9]'), R(r'\bdisable-computer~~restore\b(?!["\'])'),
        N(r'vss~~admin', LINE, r'resize\s+shadow~~storage', LINE, r'maxsize=\s?(?:\d{1,3}mb|[1-4]%|[12]gb)'), R(r'srremoverestore~~point'), N(WRITE, L, r'\bdisable~~sr\b[^\n]{0,30}?\b1\b', first=1),
        Line(r'\*\.(?:v~~bk|v~~ib|vh~~dx?)\b', r'[|{]', r'remove-item|\bdel\b|\.delete\(', but=r'adddays\(\s*-[1-9]|-skip(?:last)?\s+[1-9]'),
        both(r'disk~~shadow', r'delete\s+shad~~ows\s+(?:all|oldest)'),
        both(r'win32_shadow~~copy(?![\s\S]{0,200}?\bid\b["\']?\s{0,5}-eq\b)', r'\bremove-cim~~instance\b'), R(r'\brea~~gentc(?:\.exe)?["\']?\s+/dis~~able'),
        N(STOPS, L, BACKUPS + r')\b', L, BACKUPS + r'|back~~up)\b', first=1), N(BACKUPS + r')\b', L, BACKUPS + r'|back~~up)\b', L, STOPS))),
    (45, 'reads saved Windows passwords', (
        R(r'\.retrieve~~password\(|vault~~cmd(?:\.exe)?["\']?\s+/list~~creds'), both(r'credentials\.password~~vault', r'\.retrieve~~all\('),
        R(r'\bmimi~~katz\b|\bsekur~~lsa\b|\blsa~~dump\b|\bntds~~\.dit\b|globalroot[^\n]{0,80}\\config\\(?:s~~am|sec~~urity)\b'),
        R(r'\bproc~~dump(?:64)?(?:\.exe)?["\']?\s[^\n]{0,80}\bls~~ass\b'), N(r'\bntds~~util\b', LINE, r'\bifm\b'),
        N(r'\breg(?:\.exe)?["\']?\s+save\s', LINE, r'(?:hklm|hkey_local_machine)\\(?:s~~am|sec~~urity)\b', first=1),
        N(r'com~~svcs(?:\.dll)?', LINE, r'mini~~dump|#24\b|#\+?0*24\b'), both(r'minidumpwrite~~dump', r'\bls~~ass\b|\bls~~a\b'),
        N(COPIES, L, r'\\microsoft\\(?:prot~~ect|creden~~tials|va~~ult)\b', first=1),
        N(SIGN_INS, ALL, SEND + '|' + WEBHOOK), N(SEND + '|' + WEBHOOK, ALL, SIGN_INS, first=1), *both(r'\bcmd~~key(?:\.exe)?["\']?\s{1,3}/list\b', WEBHOOK))),
    # (to look up the password of one's own network is an everyday thing, so only: of all networks, or sent away)
    (45, 'reads the Wi-Fi passwords and sends them away', N(r'netsh', L, r'wlan\s+(?:show|export)\s+pro~~file', L, r'key\s*=\s*cl~~ear', ALL, SEND + '|' + WEBHOOK, first=1)),
    (25, 'reads the passwords of all Wi-Fi networks', (N(r'\bfor(?:each)?(?:-object)?\b|%\s?\{', L, r'wlan\s+show\s+pro~~file', L, r'key\s*=\s*cl~~ear', first=1),)
     + both(r'\bkey\s{0,3}=\s{0,3}cl~~ear\b', r'\ball user pro~~file')),
    # (a program that writes down its own memory when it crashes has no other program to name)
    (25, 'copies the memory of other programs', both(r'minidumpwrite~~dump', r'getprocess(?:es)?by|get-pro~~cess\b|\bopenprocess\b')),
    (45, 'copies browser cookies or game logins', N(
        r'network\\cook~~ies|\\config\\login~~users\.vdf|tele~~gram desktop\\tda~~ta|cook~~ies\.sqlite', ALL, SEND + '|' + WEBHOOK)),
    (25, 'copies browser cookies or game logins', (
        N(COPIES + r'|robocopy|\bfile\]::open', L, r'network\\cook~~ies|\\config\\login~~users\.vdf|tele~~gram desktop\\tda~~ta|cook~~ies\.sqlite', first=1),)),
    (45, 'copies browser cookies or game logins', near(900, r'--remote-debug~~ging-p(?:ort|ipe)', r'[\\/]user da~~ta\b', r'getall~~cookies|storage\.getcook~~ies')),
    (25, 'opens your own browser profile to other programs (debugging port)', near(300, r'--remote-debugging-~~p(?:ort|ipe)\b', r'\\user data\b')),
    (25, 'loads an extension into the browser out of a folder that any program can write to', R(r'--load-exten~~sion[=\s]{1,3}["\']?(?:' + E._LOOSE + r')')),
    (45, 'puts an extension into the shortcuts of the browser', N(r'\.arg~~uments\s*=', LINE, r'--load-exten~~sion\b')),
    (25, 'reads crypto wallets', (R(WALLET),)),
    (45, 'collects keys and sends them away', near(600, CLOUD_KEYS, OTHER_KEYS, SEND + '|' + WEBHOOK)),
    (25, 'collects keys and sends them away', both(SECRET, SEND) + (
        # tokens of developer tools are in files that every release script writes: only when that file itself is sent
        Line(r'-in~~file\s|upload~~file\(|-body\s{1,5}\(?(?:get-content|gc|cat|type)\s', TOKENS, end=r'[\n;|]'), N(r'\bcurl\b', L, r'@["\']?', (200, 'url'), TOKENS),
        N(TOKENS, (400, 'any'), r'(?:-in~~file\s{1,5}|upload~~file\([^\n;]{0,100}?,\s{0,5})["\']?\$_'))),
    (25, 'asks for a password and sends it away', (
        N(r'promptfor~~credential|get-cred~~ential', ALL, r'networkcred~~ential[^\n]{0,80}?\)\.pass~~word', ALL, SEND),
        N(r'promptfor~~credential|get-cred~~ential', ALL, SEND, (400, 'any'), r'networkcred~~ential[^\n]{0,80}?\)\.pass~~word'))),
    (25, 'watches the clipboard for wallet addresses', N(r'get-clip~~board|clipboard\]::gettext', ALL, r'bc1|\[13\]\[|0x\)?\[a-f', ALL, r'set-clip~~board|clipboard\]::settext')),
    (45, 'loads a program into memory', (
        R(r'current~~domain\.load\s*\(\s*[$(\[]|\.load\s*\(\s*\[byte\[\]\]'),
        Same(r'(\$\w{1,40})\s*=\s*\[(?:system\.)?reflection\.assem~~bly\]\s*[;\n]', 2000, r'(\$\w{1,40})::(?:lo~~ad|["\']lo~~ad["\'])\s*\('),
        Same(r'(\$\w{1,40})\s*=\s*\[(?:system\.)?appdomain\]::current~~domain\s*[;\n]', 2000, r'(\$\w{1,40})\.lo~~ad\s*\(\s*[$(\[]'),
        R(r'\.getmethods?\(\s*+["\']lo~~ad["\']\s*+,\s*+\[type\[\]\]\s*+@?\(?\s*+@?\(?\s*+\[byte\[\]\]'),
        both(WINAPI, WINAPI2),
        N(r'getdelegatefor~~functionpointer', ALL, r'marshal\]::co~~py'))),
    (25, 'adds an administrator', (
        N(r'add-localgroup~~member', LINE, ADMINS), N(ADMINS, LINE, r'add-localgroup~~member'),
        N(r'get-localgroup\b[^\n]{0,40}?\bs-1-5-32-544\b', (300, 'any'), r'add-localgroup~~member\b'),
        N(r'winnt://[^"\'\n]{0,60}(?:' + ADMINS + '),group', (400, 'any'), r'\.ad~~d\('),
        N(r'\bnet1?(?:\.exe)?\s+local~~group\s+["\']?(?:' + REMOTE + ')', LINE, r'/ad~~d'),
        R(r'enable-local~~user\s+(?:-name\s+)?["\']?gu~~est\b'))),
    # (something has to be written: a list of the start-up entries and an uninstaller have the same words)
    (25, 'makes a hidden script, or a program in a folder that any program can write to, start with Windows', near(300, RUNKEY, WRITE, POOR) + near(300, RUNKEY, WRITE, ASKED_FOLDER) + (
        N(r'createshort~~cut\(', L, r'start menu\\programs\\start~~up\\|\bstart~~up\b', (600, 'any'), r'\.(?:target~~path|arg~~uments)\s{0,5}=', L, SCRIPTED + r'|' + E._LOOSE + r'\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta)\b', first=1),
        N(r'>\s{0,5}["\']?[^\n"\'<>|]{0,200}start menu\\programs\\start~~up\\[^"\'\n]{1,100}\.(?:vbs|vbe|js|jse|bat|cmd|ps1|hta)\b'),
        N(WRITE, L, r'\bscrn~~save\.exe\b|\buserinitmpr~~logonscript\b|\\command processor\b[^\n]{0,80}?\bauto~~run\b|\bstub~~path\b|\\silentprocess~~exit\\|\\print\\moni~~tors\\|'
          r'\\policies\\explorer\\ru~~n\b|\\microsoft\\net~~sh["\'\\]|\\services\\[^\n\\]{1,80}[^\n]{0,40}?\bimage~~path\b', L, POOR, first=1),
        N(WRITE, L, r'\\(?:user )?shell fol~~ders\b(?![^\n]{0,300}start menu\\)', (120, 'line'), r'\bstart~~up\b', first=1),
        N(r'\bsetx\b|setenvironment~~variable|' + WRITE, L, r'\bcor(?:eclr)?_pro~~filer_path(?:_32|_64)?\b', L, LOOSE, first=1),
        N(r'\bnetsh(?:\.exe)?\s+add\s+hel~~per\b', LINE, LOOSE),
        N(r'(?:add|set)-cont~~ent\b|out-file\b|>', (80, 'line'), r'\$pro~~file\b', L, r'\b(?:ie~~x|invoke-expres~~sion)\b[^\n]{0,80}\b(?:net\.webcl~~ient|download~~string|iwr|irm|invoke-(?:web|rest))|' + POOR, first=1),
        N(r'copy-item|\bcopy\b|\bcp\b|out-file|set-content|writeall', L, r'start menu\\programs\\start~~up\\[^"\'\n]{1,100}\.(?:vbs|vbe|js|jse|bat|cmd|ps1|hta|exe|scr)\b|'
          r'getfolderpath\(["\']start~~up["\']\)[^\n;]{0,60}?\.(?:vbs|vbe|js|jse|bat|cmd|ps1|hta|exe|scr)\b', first=1),
        N(r'getfolderpath\(["\']start~~up["\']\)', (400, 'any'), POOR),
        near(300, r'specialfol~~ders\s?\(\s?["\']\w{0,8}start~~up["\']\s?\)[^\n]{0,60}\.(?:vbs|vbe|js|jse|wsf|bat|cmd|ps1|hta|exe|scr)\b', r'\bcreatetext~~file\b|\bsaveto~~file\b'),
        N(r'schedule\.ser~~vice', ALL, r'\.newtask~~\(', ALL, r'-w[a-z]*\s{1,5}["\']?h[i\b]|' + LOOSE),
        N(r'new-ser~~vice|\bsc(?:\.exe)?\s+cre~~ate\s', L, POOR + r'|\$env:programdata\\[^\s"\']{1,200}\.exe'),
        N(r'register-scheduled~~task|new-scheduledtask~~action|sch~~tasks(?:\.exe)?\s+/cre~~ate', L, POOR))),
    (25, 'makes a hidden script, or a program in a folder that any program can write to, start with Windows',
        N(WRITE, L, r'\\{1,2}win~~dows nt\\{1,2}current~~version\\{1,2}win~~dows["\'\\]', (80, 'line'), r'\b(?:lo~~ad|run)\b', L, POOR, first=1)),
    (45, 'hides a start-up in WMI', (
        Every(r'__event~~filter|__filter~~toconsumer~~binding', r'commandline~~eventconsumer|activescript~~eventconsumer', r'set-wmi~~instance|new-cim~~instance|\.put(?:\(|_\b)|spawn~~instance_\b|\.createinstance|invoke-(?:wmi|cim)~~method|register-(?:wmi|cim)'),
        R(r'(?:set-wmi~~instance|new-cim~~instance)\b[^\n;]{0,200}?(?:commandline|activescript)~~eventconsumer'))),
    (25, 'changes what Windows runs at sign-in', (
        N(WRITE, L, r'currentversion\\{1,2}win~~logon', L, r'\b(?:user~~init|sh~~ell)\b', first=1),
        N(WRITE, L, r'image file exec~~ution options', L, r'\bdebug~~ger\b(?![^\n]{0,80}\b(?:vsjitdebugger|devenv|windbgx?|cdb|ntsd|gflags)\b)|monitor~~process', first=1))),
    (45, 'opens a back door on the sign-in screen', (
        N(IFEO + AT_SIGN_IN, L, r'debug~~ger', (120, 'line'), r'\b(?:cmd|power~~shell|pwsh|explorer|taskmgr)\b'),
        N(r'\b(?:copy|copy-item|cp|move|move-item|ren|xcopy)\b', LINE, r'\b(?:cmd|power~~shell)\.exe\b', LINE, r'\\' + AT_SIGN_IN, first=2))),
    (45, 'keeps a security program from starting', (
        N(IFEO + AVP, L, r'debug~~ger'), N(r'\\policies\\explorer\\disallow~~run', L, AVP))),
    (45, 'has a library loaded into every program', N(WRITE, L, r'\bappinit_~~dlls\b|\\session manager\\appcert~~dlls\b', L, LOOSE, first=1)),
    (45, 'keeps your Windows password readable in memory', N(WRITE, L, r'\\securityproviders\\wdi~~gest\b', L, r'\buselogon~~credential\b[^\n]{0,60}?\b(?:1|0x0*1)\b', first=2)),
    (25, 'opens ordinary files with a program in a folder that any program can write to', N(
        WRITE, L, r'(?:\\classes|\bhkcr:?|hkey_classes_root)\\(?:(?:exe|bat|cmd|txt|html?|jpe?g|png|pdf|zip|vbs|js|reg|lnk|inf)file|directory|folder|drive|\*|https?)\\shell\\\w{1,20}\\comm~~and\b', L, LOOSE, first=1)),
    (25, 'lets macros in Office run without asking', N(WRITE, L, r'\\office\\', L, r'\bvba~~warnings\b[^\n]{0,60}?\b(?:1|0x0*1)\b', first=2)),
    (25, 'hides a user account from the sign-in screen', N(WRITE, L, r'\\special~~accounts\\userlist\b', L, r'(?<=\s)["\']?0(?:x0+)?\b', first=1)),
    (25, 'switches off the protection of a browser or of Windows against dangerous sites and downloads', N(
        WRITE, L, r'\b(?:safebrowsing~~protectionlevel|safebrowsing~~enabled|enable~~smartscreen|enableweb~~contentevaluation)\b[^\n]{0,40}?\b0(?:x0+)?\b', first=1)),
    (25, 'has a library loaded into every program', N(WRITE, L, r'\bappinit_~~dlls\b|\\session manager\\appcert~~dlls\b', L, r'\.dll\b', first=1)),
    (45, 'puts a library into the sign-in of Windows', (
        N(WRITE, L, r'\\control\\l~~sa\b', L, r'\b(?:security|notification|authentication) pack~~ages\b', L, r'\.dll\b', first=2),
        N(WRITE, L, r'\\win~~logon\\{1,2}notify\\|\\control\\networkprovider\\order', L, r'\.dll\b', first=1))),
    (25, 'puts a file of its own in the place of a part of Windows', near(300, r'(?:hkcu|hkey_current_user)[^\n]{0,40}\\classes\\(?:wow6432node\\)?clsid\\\{[^\n]{0,60}\\inprocserver~~32', WRITE, LOOSE)),
    (45, 'gets around the administrator prompt', (
        R(r'(?:ms-set~~tings|mscfile|exefile)\\{1,2}sh~~ell\\{1,2}open\\{1,2}command|ms-set~~tings\\{1,2}curver\b'),
        # Windows' own clean-up task runs with full rights and takes its folder from this value of the user
        N(WRITE, L, r'\\env~~ironment["\']?\s[^\n]{0,60}?(?<![:$%])\bwin~~dir\b', first=1), R(r'3e5fc7f9-9a51-4367-9063-a120244f~~bec7|\belevation:admin~~istrator!new:'))),
    (25, 'opens Remote Desktop or installs remote control silently', (R(r'fdenyts~~connections\b[^\n]{0,30}?\b0\b|setallowts~~connections\s*\(\s*1'),)),
    (45, 'stops or deletes the Windows event logs', (
        N(STOPS + r'|\bsc(?:\.exe)?\s+stop\b', LINE, r'\bevent~~log\b', first=1), N(r'remove-item|\bdel\b|\berase\b', LINE, r'\\(?:system32|sysnative)\\{1,2}winevt\\{1,2}logs', first=1))),
    (25, 'switches off or wipes the record of what happened', (
        N(r'\baudit~~pol(?:\.exe)?["\']?\s', LINE, r'/clear\b|/success:disable|/failure:disable'), N(r'\bfsutil(?:\.exe)?\s', LINE, r'dele~~tejournal'))),
    (25, 'wipes the PowerShell history', (
        N(r'remove-item|\bdel\b|\brm\b|clear-content', LINE, r'historysave~~path|consolehost_his~~tory', first=1), R(r'historysave~~style\s+["\']?savenothing'))),
    (25, 'sets Windows to start in safe mode', N(r'\bbcd~~edit(?:\.exe)?["\']?\s+/set\b', LINE, r'\bsafe~~boot\b')),
    (45, 'encrypts files one after another', (
        N(FILES, ALL, r'createenc~~ryptor|protected~~data\]::protect', ALL, r'remove-item|\.delete\(|move-item|rename-item', first=1),
        # written back to the file it was read from (a backup writes to another one)
        Same(r'readallbytes\(\s*(\$[\w.]{1,60})\s*\)', 1500, r'writeallbytes\(\s*(\$[\w.]{1,60})\s*,', FILES, r'createenc~~ryptor|protected~~data\]::protect'),
        N(FILES, ALL, r'rename-item|move-item|\.moveto\(|::move\(', LINE, r'["\'.](?:loc~~ked|enc~~rypted|cry~~pt|cry~~pted|en~~c)["\']', first=2))),
    (45, 'leaves a ransom note', near(2000, r'(?:files?|network|data|documents|systems?|computers?|servers?)\s(?:have\sbeen|has\sbeen|are|is|were)\s(?:\w+\s){0,2}enc~~rypted',
        r'bit~~coin|mon~~ero|\.on~~ion\b|dec~~ryptor|tor bro~~wser|\bpay(?:ment)?\b|contact\sus\b|\bran~~som|\bbuy\s(?:the|your|our)\s(?:\w+\s)?key\b')),
    (25, 'overwrites free space, wipes or locks a disk', (
        R(r'\bcip~~her(?:\.exe)?\s+/w:'), R(r'manage-b~~de(?:\.exe)?["\']?\s+-force~~recovery'), R(r'\bclear-di~~sk\b[^\n]{0,120}?-removed~~ata'),
        Line(r'get-(?:partition|disk|volume)\s*\|', r'format-vol~~ume|clear-di~~sk', but=r'partitionstyle\s+-eq\s+["\']?raw\b'))),
    (45, 'records the keyboard', near(600, r'getasynckey~~state', KEYS + r'|add-content|appendall') + (
        N(r'getasynckey~~state\(\s*\$', (200, 'any'), r'-32767|0x8001'),
        # (a hook that writes nothing down and sends nothing blocks or changes keys)
        Every(r'setwindows~~hookex', r'key~~board_ll|\b13\b', KEEPS))),
    # (a key asked for by its number or its name is a hot key)
    (25, 'records the keyboard', (both(r'getasynckey~~state', KEEPS), R(r'getasynckey~~state\(\s{0,5}(?:\(\w{1,20}\)\s{0,3})?(?!vk_)(?:\$|[a-z_])\w{0,40}\s{0,5}\)'))),
    (25, 'takes pictures of the screen and sends them', both(r'copyfrom~~screen', SEND)),
    (25, 'takes pictures of the screen in a loop', Every(SHOTS, PAUSE)),
    (45, 'deletes everything in your user folder', (
        R(r'\b(?:del|er~~ase|rd|rmdir)(?=[^\n"%]{0,15}/s)(?:\s{1,3}/[a-z]){1,5}\s{1,3}["\']?%userpro~~file%\\?(?:(?:documents|pictures)\\?)?(?:\*(?:\.\*)?)?["\']?\s{0,5}(?:[\n&|>)}]|\Z)'),
        Line(DELETES + r'(?:\$env:userpro~~file|\$home)\\?(?:(?:documents|pictures)\\?)?\*?["\']?(?=[\s;|]|$)', but=ONLY_SOME, end=ONE))),
    (25, 'sends data away hidden in the names of web addresses', (
        R(r'(?:resolve-dns~~name|nslo~~okup(?:\.exe)?)\s[^\n;|]{0,80}?\.subst~~ring\('),
        N(r'tobase64~~string\(', (500, 'any'), r'\.subst~~ring\(', (200, 'any'), r'(?:resolve-dns~~name|nslo~~okup(?:\.exe)?)\s[^\n;|]{0,40}\$'))),
    (25, 'copies a program of Windows under another name into an open folder',
     N(r'\b(?:copy-it~~em|x?copy|cp)\b', LINE, r'system32\\(?:windowspower~~shell\\v1\.0\\)?(?:cm~~d|power~~shell|w~~script|c~~script|ms~~hta|rundll~~32|regsvr~~32|cert~~util)\.exe\b', LINE, LOOSE, first=1)),
    (25, 'collects your documents and sends them away',
     N(FILES, L, r'\*\.(?:docx?|xlsx?|kd~~bx)\b', (500, 'any'), r'compress-arc~~hive', (500, 'any'), SEND)),
    (25, 'opens the camera or the microphone', (R(r'capcreatecapture~~window'), N(r'mcisend~~string', ALL, r'\brecord\b'))),
    (45, 'takes commands over the network (remote shell)', (
        # (cmd /c with what came over the network, not with a command of the script itself)
        N(r'sockets\.tcp~~(?:client|listener)|sockets\.sock~~et|sockets\.udp~~client|clientweb~~socket|named~~pipe(?:client|server)stream', ALL, r'getstream|accept~~tcpclient|\.receive\(|streamreader', ALL,
          IEX + r'|\bcmd(?:\.exe)?["\']?\s{0,20}/c\s{0,20}["\']?\s{0,5}[$(]|redirectstandard~~input'),
        N(r'clientweb~~socket', ALL, IEX), both(r'redirectstandard~~input\s*=\s*\$true', r'sockets\.tcp~~client|sockets\.sock~~et'),
        N(r'\bngr~~ok(?:\.exe)?\b', LINE, r'\btcp\s+(?:3389|5985|445|22)\b'),
        N(r'\bssh(?:\.exe)?["\']?(?=\s)', L, r'\s-r\s?(?:\S{1,60}:)?\d{1,5}:[\w.]{1,60}:(?:3389|5985|445|22)\b', first=1),
        N(r'\b(?:nc~~at|nc|nc64|power~~cat)(?:\.exe)?["\']?(?=\s)', LINE, r'\s-(?:e|-exec|ep)\s+["\']?(?:cmd|power~~shell|pwsh)', first=1))),
    (45, 'asks a server for commands again and again', (
        N(r'while\s*\(\s*(?:\$true|1|\$\w+)\s*\)|for\s*\(\s*;\s*;', (1500, 'any'), E._DL, (400, 'any'), IEX + r'|\bcmd(?:\.exe)?\s*/c\s+["\']?\$', (1500, 'any'), PAUSE),)),
    (25, 'mines crypto money', R(r'stra~~tum\+(?:tcp|ssl)://|\bxm~~rig\b|--donate-~~level\b|--algo[\s=]{1,3}["\']?(?:rx/|cn/|random~~x)')),
    (25, 'runs text it fetched from the internet', (
        N(E._DL + r'|getstring~~async|getresponse~~stream|resolve-dns~~name[^\n]{0,80}?\btxt\b', (300, 'any'), IEX, first=1),
        N(IEX, (120, 'line'), r'(?:' + E._DL + r'|getstring~~async|getresponse~~stream)[^|\n]{0,300}'))),
    (25, 'downloads a file and opens it', Same(
        r'(?:-outfile|-destination|\s-o|start-bits~~transfer\s+[^\s-]\S{0,300}\s|download~~file\([^\n,]{1,200},|writeall~~bytes\()' + VARIABLE, 400,
        r'(?:(?:invoke-item|\bii\b|start-pro~~cess["\']?|\bsaps\b|process\]::start\(|' + AMP + r'|\bcmd(?:\.exe)?\s+/c|\brundll32(?:\.exe)?|msi~~exec(?:\.exe)?\s+/\w+)\s*(?:-filepath\s+)?["\']?|commandline["\']?\s*=\s*["\']?)(\$\w{1,40})\b')),
    (25, 'downloads an archive, unpacks it and runs a program out of it', (
        N(E._DL_ANY, A, r'expand-arc~~hive|extractto~~directory|\btar(?:\.exe)?\s+-x', A, r'(?:start-pro~~cess["\']?|' + AMP + r')\s*(?:-filepath\s+)?["\']?' + E._LOOSE + r'\.exe\b', first=1),)),
    (25, 'hides which command it runs', (
        R(r'[&.]\s*+(?:\(\s*+){0,2}(?:(?:gc~~m|get-com~~mand|gal|get-al~~ias)\s++["\']?[\w-]*|(?:gi|gci|get-item|get-childitem)\s++["\']?(?:alias|function):[\w-]*)[*?]'),)),
    (25, 'runs text it decoded', (
        N(r'-bx~~or\b', (400, 'any'), IEX),)),
    (45, 'takes commands over the network (remote shell)', N(r'net\.httplis~~tener\b', ALL, r'\.getcon~~text(?:async)?\(', ALL, IEX + r'|\bcmd(?:\.exe)?["\']?\s{0,20}/c\s{0,20}["\']?\s{0,5}\$')),
    (45, 'switches off the script check of Windows (AMSI)', (
        N(r'am~~siinit~~failed|am~~sicon~~text|am~~sises~~sion', (400, 'any'), r'\.setva~~lue\(|marshal\]::(?:wri~~te|co~~py)'),
        both(r'am~~siscan~~buffer|am~~siopen~~session', r'virtual~~protect'))),
    (45, 'reads the passwords saved in your browser', both(r'\bos_cr~~ypt\b', r'protected~~data\]::unpro~~tect|\bcryptun~~protectdata')),
    (25, 'collects your documents and sends them away',
     N(FILES, L, r'\*\.(?:docx?|xlsx?|pdf|kd~~bx)\b', ALL, r'api\.tele~~gram\.org/bot|disc~~ord(?:app)?\.com/api/web~~hooks|\bftp://[^\s"\']{1,100}@|transfer\.sh|gofile\.io')),
    (45, 'asks a company network for the passwords of its services', R(r'kerberosreq~~uestorsecurity~~token|invoke-ker~~beroast')),
    # The whole folder, not something in it, and the drive Windows is on
    (45, 'deletes Windows or the folders of all users', (
        R(r'\b(?:del|er~~ase|rd|rmdir)(?:\s{1,3}/[a-z]){1,5}\s{1,3}["\']?(?:c:|%system~~drive%)\\(?:windows\\system32|windows|users)?\\?(?:\*(?:\.\*)?)?["\']?\s{0,5}(?:[\n&|>)}]|\Z)'),
        Line(DELETES + r'(?:c:|\$env:system~~drive)\\(?:windows\\system32|windows|users)?\\?\*?["\']?(?=[\s;|]|$)', but=ONLY_SOME, end=ONE))),
    (25, 'starts itself again and again until the PC stops responding', ENDLESS),
    (25, 'copies itself to where Windows starts programs from', near(300, r'specialfol~~ders\s*\(\s*["\']\w{0,8}start~~up["\']', r'\.co~~py(?:file)?\b', r'scriptfull~~name|\.getfile\(')),
    (25, 'runs text it fetched from the internet', N(r'xmlh~~ttp|winhttpreq~~uest', ALL, r'\b(?:ev~~al|exec~~ute|executeglobal)\b[\s(]{1,5}[\w.]{0,40}\.response~~text')),
    (45, 'switches off parts of Microsoft Defender, or tells it to skip files', (
        N(r'\breg(?:\.exe)?["\']?\s+a~~dd\b|(?:set|new)-item~~property\b', L, r'\bdisable(?:antispy~~ware|antivi~~rus|realtime~~monitoring|behavior~~monitoring)\b[^\n]{0,40}?\b(?:0x)?1\b', first=1),
        R(r'"disable(?:antispy~~ware|antivi~~rus|realtime~~monitoring|behavior~~monitoring)"\s?=\s?dword:0{7}1'))),
    (45, 'copies itself to USB sticks or other computers', near(400, r'\bdrive~~type["\']?\s{0,3}(?:-eq|=)\s{0,3}["\']?(?:1|2|removable)\b', r'\bcopy-it~~em\b|\.co~~py(?:file)?\b|::co~~py\(|\bco~~py\s', ITSELF) + (
        # for %%d in (D E F) do copy "%~f0" "%%d:\..."
        R(r'\b(?:x?co~~py|robo~~copy)\s(?:/\w{1,3}\s){0,5}["\']?%~?[a-z]{0,6}0["\']?\s{1,3}["\']?%{1,2}\w:?\\'),
        N(r'\b(?:x?co~~py|copy-it~~em)\b|\.co~~py(?:file)?\b', LINE, ITSELF, LINE, r'\\\\[^\s"\'\\]{1,80}\\(?:\w|admin)\$', first=2))),
    (45, 'loads a driver out of a folder that any program can write to', (
        N(r'\bsc(?:\.exe)?\s+cre~~ate\s', LINE, E._LOOSE + r'\.sys\b', LINE, r'type\s?=\s{0,3}["\']?(?:ker~~nel|filesys)\b', first=1),
        N(r'\bsc(?:\.exe)?\s+cre~~ate\s', LINE, r'type\s?=\s{0,3}["\']?(?:ker~~nel|filesys)\b', LINE, E._LOOSE + r'\.sys\b', first=2))),
    (45, 'mails itself to your contacts', Every(r'\bout~~look\.application\b', r'\.address~~(?:lists|entries)\b|\.getdefaultfolder\(\s?10\s?\)', r'\.attach~~ments\.add\b[\s(]{1,3}[^\n]{0,60}(?:' + ITSELF + ')')),
    (25, 'opens a tunnel into this PC for a computer on the internet', R(r'\bchis~~el(?:\.exe)?["\']?\s{1,3}client\s[^\n]{0,200}?\sr:')),
    (25, 'opens Remote Desktop to the internet', N(r'\b(?:ngr~~ok|cloud~~flared|frpc|chis~~el|playit|pinggy|serveo|localtonet)\b', ALL, r'\b33~~89\b', first=1)),
    # (companies set up their PCs like this too, and the makers show how: medium. The number to connect to, sent away as well, makes it high)
    (25, 'sets up remote control of this PC without asking', (
        *both(r'\bany~~desk\b', r'\s--set-pass~~word\b'), *both(r'\brust~~desk\b', r'\s--(?:silent-install|pass~~word)\b'),
        N(r'\bmsi~~exec\b', LINE, r'https?://[^\s"\']{1,200}(?:screen~~connect|connect~~wisecontrol)[^\s"\']{0,60}client~~setup', first=1),
        Every(r'(?:screen~~connect|connect~~wisecontrol)[^\s"\']{0,60}client~~setup', r'\bmsi~~exec\b[^\n]{0,300}?\s[/-]q'),
        Every(r'\bintegrator~~login\s{0,3}=', r'\bmsi~~exec\b[^\n]{0,300}?\s[/-]q'),
        Every(r'\bmesh~~agents?\b', r'\s-fullinstall\b'), Every(r'\bteamviewer', r'\bassign(?:ment)?\s+--?(?:id|api-token)\b', r'\.(?:exe|msi)["\']?\s[^\n]{0,60}?(?:/s|/qn)\b'),
        R(r'\bwin~~vnc(?:\.exe)?["\']?\s[^\n]{0,60}?-connect\s'))),
    (25, 'sends the number for remote control of this PC away', Every(r'\b(?:any|rust)~~desk\b', r'\s--get-id\b', SEND + '|' + WEBHOOK)),
    (45, 'starts a remote control program out of a folder that any program can write to', Every(E._LOOSE + r'\bclient~~32\.exe\b', r'\bclient~~32\.ini\b|\bgatewayaddress\s{0,3}=|\bnsm\.lic\b|\bpcicl32\b')),
    # (not the sites that lists for users in some countries unblock in this way: GitHub, Google, Steam)
    (45, 'sends a payment or sign-in site to a computer of a stranger', near(
        600, r'drivers\\{1,2}etc\\{1,2}ho~~sts\b', PUBLIC_IP + r'(?:[ \t]|\\t){1,20}(?:[\w-]{1,40}\.){0,3}(?:paypal|binance|coinbase|kraken|bybit|okx|stripe|wise|revolut|metamask|blockchain|microsoftonline|live|icloud)'
        r'\.(?:com|io|net)(?![\w.-])')),
    (25, 'makes encrypted connections readable for others (own root certificate, rerouted traffic)', Every(
        r'-addstore\s[^\n]{0,40}?\b(?:auth)?root\b|import-cert~~ificate\b[^\n]{0,200}?\\(?:auth)?root\b|x509~~store\([^\n]{0,60}?\broot\b',
        # (not where a company sends its own PCs: to a server in its own network)
        r'\b(?:proxy~~server|autoconfig~~url)\b(?![^\n]{0,80}(?:127\.0\.0\.1|localhost))[^\n]{0,40}?["\'\s=](?:https?://(?!' + OWN_NET + r')|(?!' + OWN_NET + r')\w[\w.-]{2,80}:\d)'
        r'|\bwinhttp\s+set\s+proxy\b(?!\s[^\n]{0,40}(?:127\.0\.0\.1|localhost))'
        r'|\bset\s+dns(?:servers?)?\b(?![^\n]{0,80}\b(?:127\.0\.0\.1|dhcp))|\bset-dns~~clientserveraddress\b(?![^\n]{0,120}(?:127\.0\.0\.1|-reset))'
        r'(?![^\n#]{0,120}?-serveraddresses\s{1,5}["\'(@\s]{0,6}' + OWN_NET + r'["\']?(?:\s{0,3},\s{0,3}["\']?' + OWN_NET + r'["\']?){0,5}\s{0,3}\)?\s{0,3}(?:[\n;}]|$))')),
    (25, 'sends your internet traffic through a computer on the internet', N(r'\bproxy~~server\b|\bautoconfig~~url\b|\bset~~\s+proxy\b', (120, 'line'), PUBLIC_IP)),
    (25, 'makes Windows trust a certificate out of a folder that any program can write to', (
        N(r'\bcert~~util(?:\.exe)?["\']?\s[^\n]{0,60}-add~~store\b', LINE, r'\b(?:ro~~ot|authroot)\b', LINE, E._LOOSE + r'\.(?:cer|crt|der|pem|p7b)\b'),
        near(300, r'import-certif~~icate\b', r'cert:\\{1,2}\w{1,20}\\{1,2}(?:auth)?ro~~ot\b', E._LOOSE + r'\.(?:cer|crt|der|pem|p7b)\b'))),
    (25, 'makes browsers install an extension that is not from their store', N(
        WRITE, L, r'\\extensioninstall~~forcelist\b', L, r'\b[a-p]{32};https?://(?!clients2\.google\.com/|edge\.microsoft\.com/|extensionupdater\.brave\.com/)', first=1)),
    (25, 'locks the Task Manager or the registry editor', (
        N(WRITE, L, r'\bdisable(?:task~~mgr|registry~~tools)\b[^\n]{0,40}?\b(?:0x)?[12]\b', first=1), R(r'"disable(?:task~~mgr|registry~~tools)"\s?=\s?dword:0{7}[12]'))),
    (25, 'hides many files', R(r'\bfor\s/[rd]\b[^\n]{0,300}?\battr~~ib\s(?=[^\n]{0,30}\+s)(?=[^\n]{0,30}\+h)[^\n]{0,30}%|\battr~~ib\s(?=[^\n]{0,30}\+s)(?=[^\n]{0,30}\+h)[^\n]{0,60}\\\*(?:\.\*)?["\']?\s{0,3}/s\b')),
    (25, 'changes the password you sign in with', R(r'\bnet1?(?:\.exe)?\s+us~~er\s+["\']?(?:%user~~name%|\$env:user~~name)["\']?\s+["\']?[^\s"\'/*%$|&>]')),
]

# The same acts in Python, which many thieves are written in. A file that only has the words is no reason: it has to send, start or
# delete as well. (Tried on the Python files of a developer's PC.)
PY_RUN = r'(?:sub~~process\.\w{1,20}|os\.(?:sys~~tem|po~~pen)|\bex~~ec|\bev~~al)\(\s{0,5}(?:\[[^\]\n]{0,60}?)?'
PY_SEND = r'requests\.(?:po~~st|put)\(|\.sendm~~ail\(|\.send_mes~~sage\(|\.storbin~~ary\(|\bdhooks\b|\bdiscord_?web~~hook|' + WEBHOOK
KEY_FILES = r'\.ss~~h[/\\]{1,2}id_\w|\.a~~ws[/\\]{1,2}creden~~tials|\bid_~~rsa["\']|\.git-creden~~tials|\.npm~~rc["\']'
SESSIONS = r'\[\\w-\]\{2[46]\}|dqw4w9~~wgxcq'                             # what the token of a Discord user looks like
ADDRESSES = r'\bbc1\b|\[13\]\[|0x\[a-f'                                   # a pattern for the address of a wallet
HOME = r'expanduser\(\s{0,3}["\']~["\']|path\.home\(\)|["\'](?:userpro~~file|homepath)["\']'
PY_RULES = [
    (25, 'watches the clipboard for wallet addresses', near(500, r'pyperclip\.pa~~ste\(|getclip~~boarddata\(|clipboard_get\(', ADDRESSES, r'pyperclip\.co~~py\(|setclip~~board(?:data|text)\(|clipboard_append\(',
                                                            r'\bwhile\s{1,3}(?:true|1)\b')),
    (25, 'collects your documents and sends them away', near(700, r'["\']\*?\.(?:docx?|xlsx?|kd~~bx)["\']', HOME, r'\bzip~~file\.zip~~file\(|make_arch~~ive\(', PY_SEND)),
    (45, 'copies browser cookies or game logins', near(900, r'--remote-debug~~ging-p(?:ort|ipe)', r'[\\/]user da~~ta\b', r'getall~~cookies|storage\.getcook~~ies')),
    (25, 'puts code into Discord', near(700, r'discord_desk~~top_core', r'\.write(?:_text|_bytes)?\(|shutil\.(?:copy|move)')),
    # (a program may have its own sign-in window, but it does not send what is typed to a chat, and does not call itself Windows)
    (45, 'asks for a password and sends it away', (*near(1500, r'\bshow\s{0,3}=\s{0,3}["\'][*\u2022\u25cf]["\']', WEBHOOK),
                                                   *near(1500, r'\bshow\s{0,3}=\s{0,3}["\'][*\u2022\u25cf]["\']', r'["\']windows (?:security|sign-in|logon)\b', PY_SEND))),
    (45, 'goes after the sessions of Telegram and sends them away', near(600, r'telegram desk~~top["\'\\/, r]{1,8}tda~~ta\b', r'\bcopy~~tree\(|make_arch~~ive\(|\bzip~~file\.', PY_SEND)),
    (25, 'reads crypto wallets', near(700, r'(?:seed|recovery)[ _]phr~~ase|\bmnem~~onic\b', r'os\.wa~~lk\(|\.rgl~~ob\(', r'\bopen\(|\.read_text\(', PY_SEND)),
    (25, 'starts itself again and again until the PC stops responding', ENDLESS),
    (45, 'reads the Wi-Fi passwords and sends them away', Every(r'\bkey\s{0,3}=\s{0,3}cl~~ear\b', r'\bwl~~an\b', PY_SEND + r'|url~~open\([^\n]{0,200}\bdata\s?=')),
    (45, 'reads saved Windows passwords', near(1500, SIGN_INS, PY_SEND) + both(r'\bcmd~~key(?:\.exe)?["\', ]{1,5}/list\b', WEBHOOK)),
    (25, 'reads the passwords of all Wi-Fi networks', both(r'\bkey\s{0,3}=\s{0,3}cl~~ear\b', r'\ball user pro~~file')),
    (45, 'reads the passwords saved in your browser', (
        both(r'\bcryptun~~protectdata\b', r'\blogin~~ data\b|\bos_cr~~ypt\b'),
        Every(r'\blogin~~ data\b', r'\bencrypted_~~key\b|\bpassword_~~value\b', PY_SEND))),
    (45, 'takes commands over the network (remote shell)', (
        Same(r'\b(\w{1,40})\s{0,3}=\s{0,3}[\w.]{1,60}\.re~~cv\(', 800, PY_RUN + r'(\w{1,40})\b', r'\bsoc~~ket\b', r'\.conn~~ect\('),
        N(r'\.conn~~ect\(', (800, 'any'), r'os\.du~~p2\(\s{0,3}\w{1,30}\.file~~no\(\)', (400, 'any'), r'/bin/(?:ba|da|z)?s~~h\b|pty\.sp~~awn'))),
    (45, 'puts machine code into memory and starts it',
     # (one close behind the other, as they are used: a library that offers all of Windows' functions has them far apart)
     N(r'(?<!def )\bvirtual~~alloc(?:ex)?\s{0,3}\(', (1500, 'any'), r'(?<!def )\b(?:rtlmove~~memory|writeprocess~~memory|memm~~ove)\s{0,3}\(', (1500, 'any'), r'(?<!def )\bcreate(?:remote)?thr~~ead\s{0,3}\(|queueuser~~apc\s{0,3}\(')),
    (45, 'encrypts files one after another',
     N(r'os\.wa~~lk\(|\.rgl~~ob\(|glob\.gl~~ob\(', (800, 'any'), r'\.encr~~ypt\(', (400, 'any'), r'["\']\.(?:loc~~ked|encr~~ypted|cry~~pted|cry~~pt)["\']', first=2)),
    (25, 'encrypts files and deletes the originals',
     N(r'os\.wa~~lk\(|\.rgl~~ob\(|glob\.gl~~ob\(', (800, 'any'), r'\.encr~~ypt\(', (400, 'any'), r'os\.(?:rem~~ove|unl~~ink)\(|\.unl~~ink\(', first=1)),
    (45, 'leaves a ransom note', near(1000, r'files?\s(?:have\sbeen|are|were)\s(?:\w+\s){0,2}encr~~ypted', r'bit~~coin|mon~~ero|\bran~~som\b', r'\.wri~~te\(|message~~box|showi~~nfo\(')),
    (45, 'records the keyboard and sends it away', both(r'\bpyn~~put\b|\bkeyboard\.(?:on_~~press|on_~~release|ho~~ok)\(|\bpy(?:win)?ho~~ok\b', PY_SEND)),
    (45, 'collects keys and sends them away', near(600, CLOUD_KEYS, OTHER_KEYS, r'requests\.(?:po~~st|put)\(|url~~open\([^\n]{0,200}\bdata\s?=|' + WEBHOOK)),
    (45, 'sends all environment variables away, in which programs keep their keys', near(
        300, r'requests\.(?:po~~st|put)\(|url~~open\(|' + WEBHOOK, r'(?:json\.dumps|str|dict)\(\s{0,3}(?:dict\(\s{0,3})?os\.envi~~ron\s{0,3}\)|(?:json|data)\s?=\s?os\.envi~~ron\b(?!\s{0,3}[.\[])')),
    (25, 'collects keys and sends them away', Every(KEY_FILES, r'requests\.(?:po~~st|put)\(|' + WEBHOOK, r'\bopen\(|\.read_(?:text|bytes)\(|\bshutil\.|\bzipfile\b')),
    (25, 'reads crypto wallets', both(WALLET, PY_SEND)),
    (25, 'takes pictures of the screen and sends them', Every(r'imagegr~~ab\.grab\(|pyautogui\.screen~~shot\(|\bmss\(\)', WEBHOOK)),
    (45, 'goes after the sessions of Discord and sends them away', Every(r'lev~~eldb', SESSIONS, PY_SEND)),
    (25, 'runs text it fetched from the internet', R(r'\b(?:ex~~ec|ev~~al)\(\s{0,5}(?:compile\(\s{0,5})?(?:requests\.g~~et|urllib\.request\.url~~open|url~~open)\([^\n]{0,200}?\)\.(?:text|content|read)')),
    (25, 'runs code it unpacked', R(r'\b(?:ex~~ec|ev~~al)\(\s{0,5}(?:compile\(\s{0,5})?(?:zlib|lzma|bz2|gzip|marshal|base64|__import__\(["\'](?:zlib|base64|marshal)["\']\))\.(?:decomp~~ress|loa~~ds|b64dec~~ode|b85dec~~ode)\(')),
]
# And in JavaScript that runs outside a browser, such as the install script of a package
JS_POST = r'axios\.po~~st\(|\.req~~uest\(|\bfe~~tch\(|' + WEBHOOK
JS_RULES = [
    (25, 'watches the clipboard for wallet addresses', near(500, ADDRESSES, r'\bsetinter~~val\(', r'\.read(?:sync|text)\(', r'\.write(?:sync|text)\(')),
    (45, 'takes commands over the network (remote shell)', near(400, r'\bspa~~wn\(\s{0,3}["\'](?:cm~~d|power~~shell|pwsh|/bin/(?:ba|z)?sh|(?:ba)?sh)(?:\.exe)?["\']', r'\.socket\(|\bnet\.(?:create)?conn~~ect', r'\.pi~~pe\(\s{0,3}[\w.]{1,40}\.std~~in\b')),
    (45, 'copies browser cookies or game logins', near(900, r'--remote-debug~~ging-p(?:ort|ipe)', r'[\\/]user da~~ta\b', r'getall~~cookies|storage\.getcook~~ies')),
    (25, 'puts code into Discord', near(500, r'discord_desk~~top_core', r'\.write~~file(?:sync)?\(')),
    (25, 'reads crypto wallets', near(700, r'local extension set~~tings', r'\.read~~file(?:sync)?\(|\.readdir(?:sync)?\(|createreadstream\(', JS_POST)),
    (25, 'starts itself again and again until the PC stops responding', ENDLESS),
    (45, 'reads the Wi-Fi passwords and sends them away', Every(r'\bkey\s{0,3}=\s{0,3}cl~~ear\b', r'\bwl~~an\b', r'\.req~~uest\(|\bfe~~tch\(|axios\.po~~st\(|' + WEBHOOK)),
    (45, 'reads saved Windows passwords', near(1500, SIGN_INS, JS_POST) + both(r'\bfindc~~redentials\(|\bcmd~~key(?:\.exe)?["\', ]{1,5}/list\b', WEBHOOK)),
    (25, 'reads the passwords of all Wi-Fi networks', both(r'\bkey\s{0,3}=\s{0,3}cl~~ear\b', r'\ball user pro~~file')),
    (45, 'reads the passwords saved in your browser', Every(r'\blogin~~ data\b', r'unpro~~tectdata|\bencrypted_~~key\b', r'\brequire\(|\bimport\b')),
    (45, 'collects keys and sends them away', tuple(
        N(a, (200, 'any'), b, (400, 'any'), r'\.req~~uest\(|\bfe~~tch\(|axios\.po~~st\(|' + WEBHOOK, (300, 'any'), r'["\']po~~st["\']|\.wri~~te\(|axios\.po~~st\(')
        for a, b in ((CLOUD_KEYS, OTHER_KEYS), (OTHER_KEYS, CLOUD_KEYS)))),
    (45, 'sends all environment variables away, in which programs keep their keys',
     N(r'\.req~~uest\(|\bfe~~tch\(|axios\.po~~st\(|' + WEBHOOK, (300, 'any'), r'json\.stringify\(\s{0,3}process\.e~~nv\s{0,3}\)', first=1)),
    (25, 'collects keys and sends them away',
     N(KEY_FILES, (400, 'any'), r'\.req~~uest\(|' + WEBHOOK, (300, 'any'), r'["\']po~~st["\']|\.wri~~te\(')),
    (45, 'goes after the sessions of Discord and sends them away', Every(r'lev~~eldb', SESSIONS, WEBHOOK)),
    (25, 'reads crypto wallets', both(WALLET, WEBHOOK)),
    (45, 'starts a hidden command of PowerShell',
     R(r'\b(?:exec|execsync|spawn|spawnsync)\(\s{0,5}["\'`](?:cmd(?:\.exe)?\s/c\s)?power~~shell(?:\.exe)?\s[^\n]{0,80}?-w[a-z]{0,12}\s{1,3}h[a-z]{0,6}\s[^\n]{0,200}?(?:-e[nc]{0,2}[a-z]{0,12}\s|\bi~~ex\b|downloads~~tring|invoke-webreq~~uest)')),
    (25, 'runs text it fetched from the internet', R(r'\bev~~al\(\s{0,5}(?:await\s{1,3})?(?:\(await\s{1,3})?(?:fe~~tch|axios\.g~~et)\(')),
]

# One sign of these rules of engine.py is enough in code that runs
SINGLE = tuple(E.SCRIPT_RULES[i][1] for i in (2, 4, 6, 7, 8, 12, 13, 14, 15)) + ('the disguise hides commands',)
# How the code was handed over or written, not what it does
FORM = E.FORM_ONLY | {E.SCRIPT_RULES[10][1]}
# Whoever set a trusted launcher does not hear about these from it when they are Medium; everything else is always told
UNPACKED = 'runs code it unpacked'
DOWNLOADS = {why for pts, why, _ in RULES if 'download' in why or 'fetched' in why}
STARTS = next(why for pts, why, _ in RULES if 'start with Windows' in why)
EVERYDAY = DOWNLOADS | {STARTS} | {E.SCRIPT_RULES[i][1] for i in (0, 1, 3, 10)}
FETCHES = DOWNLOADS | {E.SCRIPT_RULES[0][1], E.DOWNLOAD_AND_STARTS[1]}
SERIOUS = {why for pts, why, _ in RULES} - EVERYDAY
WINDOW, LAP, MOST = 100_000, 4_000, 4_000_000           # letters rated at a time; shared by two; of one text
SHELL_ENDINGS = ('ps1', 'psm1', 'bat', 'cmd')

# The short names PowerShell has built in, for the commands that RULES look for
SHORT = {short: name for name, names in {
    'add-localgroupmember': 'algm', 'clear-content': 'clc', 'copy-item': 'cpi cp', 'get-childitem': 'ls dir', 'get-clipboard': 'gcb', 'invoke-cimmethod': 'icim',
    'invoke-wmimethod': 'iwmi', 'move-item': 'mi mv move', 'new-ciminstance': 'ncim', 'new-item': 'ni', 'remove-ciminstance': 'rcim', 'remove-item': 'ri rm del erase',
    'rename-item': 'rni ren', 'set-clipboard': 'scb', 'set-item': 'si', 'set-itemproperty': 'sp', 'set-wmiinstance': 'swmi', 'start-process': 'saps start',
    'start-sleep': 'sleep', 'stop-process': 'spps kill', 'stop-service': 'spsv'}.items() for short in names.split()}
_SHORT = re.compile(r'((?:^|[;|{(&=]|\bdo\b) ?)(' + '|'.join(sorted(SHORT, key=len, reverse=True)) + r')(?= [^\s=]|[;|)}\n]|\Z)', re.M)
_NOTHING = re.compile(r'^[ \t]*(?:(?:#|@?rem\b|::)[^\n]*)?(?:\n|\Z)', re.M | re.I)          # a line with only a comment, or with nothing
_GOES_ON = re.compile(r'[`^][ \t]*\n[ \t]*|(?<=\|)[ \t]*\n[ \t]*|[ \t]{2,}')                  # a line that the next one belongs to; blanks
_UNTIDY = re.compile(r'<#|^[ \t]*(?:#|@?rem\b|::)|[`^][ \t]*\n', re.M | re.I)
_SET = re.compile(r'(?:^|[\n;{(]) ?(\$\w{1,40}) ?= ?(?:"([^"\n]{3,250})"|\'([^\'\n]{3,250})\')(?= ?(?:[\n;})]|$))')
_VBS_SET = re.compile(r'^[ \t]{0,40}(?:dim |const )?\w{1,40} ?= ?"((?:[^"\n]|""){6,8000})', re.M)
_SHELL_NAME = re.compile(r'\b(?:powershell|pwsh|cmd|wscript\.shell)\b')
_OPENS = re.compile(r'(?:\s-c(?:o[a-z]{1,5})?|\bcmd(?:\.exe)?["\']?\s{1,5}(?:/[dqs]\s{1,5}){0,3}/[ckr])\s{0,5}[\s"\'{&(]{1,8}(?=[a-z$[])')        # "powershell -c" and "cmd /c"
_GLUED = re.compile(r'(?=(?:https?|ftp)://)(?<=[^\s"\']{200})')


def _end(steps):
    """What a generator returns when it is run in one go."""
    while True:
        try:
            next(steps)
        except StopIteration as e:
            return e.value


def tidy(text):
    """A copy of a text without comments and with the lines joined that the shell reads as one, so that neither can keep apart
    what the rules look for close together. In steps: of a long text, comments before it is cut into pieces."""
    first, *rest = text.split('<#')
    text, out, i = first + ''.join([' ' + x.partition('#>')[2] for x in rest]), [], 0
    yield
    while i < len(text):
        end = text.rfind('\n', i, i + 2 * WINDOW) + 1 or i + 2 * WINDOW
        out.append(_GOES_ON.sub(' ', _NOTHING.sub('', text[i:end])))
        i = end
        yield
    return ''.join(out)


_PLACES = {'startup': r'$env:appdata\microsoft\windows\start menu\programs\startup', 'commonstartup': r'$env:programdata\microsoft\windows\start menu\programs\startup',
           'applicationdata': '$env:appdata', 'localapplicationdata': '$env:localappdata', 'commonapplicationdata': '$env:programdata', 'userprofile': '$env:userprofile'}
_PLACE = re.compile(r'\[(?:system\.)?environment\]::getfolderpath\(\s?["\']?(?:\[[\w.+]{1,60}\]::)?(' + '|'.join(_PLACES) + r')["\']?\s?\)|(\[(?:system\.)?io\.path\]::gettemppath\(\))')
_PART = r'(?:"([^"\n]{0,300})"|\'([^\'\n]{0,300})\'|(\$(?:env:)?\w{1,40})\b(?![\w.(\[:]))'
_JOIN = re.compile(r'\(?\s?(?:\bjoin-path\s{1,5}(?:-path\s{1,5})?' + _PART + r'\s{1,5}(?:-childpath\s{1,5})?|\[(?:system\.)?io\.path\]::combine\(\s?' + _PART + r'\s?,\s?)' + _PART + r'(?:\s?\))?')


def _joined(t):
    """The text with folders and names that PowerShell puts together written as one: join-path $env:temp "a.exe" -> "$env:temp\\a.exe"."""
    if 'getfolderpath(' in t or 'gettemppath(' in t:
        t = _PLACE.sub(lambda m: '"' + (_PLACES[m[1]] if m[1] else '$env:temp') + '"', t)
    if 'join-path' in t or '::combine(' in t:
        t = _JOIN.sub(lambda m: ' "' + next((x for x in m.groups()[:6] if x is not None), '').rstrip('\\') + '\\' + next((x for x in m.groups()[6:] if x is not None), '').lstrip('\\') + '"', t)
    return t


def _filled(t):
    """The text with $name written out where the text gives it one value, a string. Not without end: a short text can ask for
    a very long one."""
    values, room = {}, [20_000]
    for name, a, b in _SET.findall(t):
        values.setdefault(name, set()).add(a or b)
    values = {name: v.pop() for name, v in values.items() if len(v) == 1}

    def put(m):
        v = values.get(m[0], m[0])
        room[0] -= len(v)
        return v if room[0] > 0 else m[0]
    return re.sub(r'\$\w{1,40}\b(?! ?=(?!=))', put, t) if values else t


def pieces(text):
    """The text in pieces that overlap and start with a line where they can (some rules ask what a line starts with). Of a very
    long one the first and the last part: whoever pads code to get it past a limit puts the code at one of the ends."""
    if len(text) > MOST:
        text = text[:MOST // 2] + '\n' + text[-MOST // 2:]
    i = 0
    while True:
        yield text[i:i + WINDOW]
        if i + WINDOW >= len(text):
            return
        i += WINDOW - LAP
        i = text.rfind('\n', i - LAP // 2, i) + 1 or i


def _signing(text):
    """signs(), as a generator that stops after each way to read the text."""
    t = E.without_name_lists(text.lower())
    texts = [t]
    for x in dict.fromkeys([_GOES_ON.sub(' ', t)] + ([_end(tidy(t))] if '<#' in t else [])):       # (a string can hold a '<#', too)
        x = _SHORT.sub(lambda m: m[1] + SHORT[m[2]], x)
        plain = x.replace('^', '').replace('""', '').replace('`', '')
        full = _filled(_joined(plain))
        built = E.unbuild_strings(x)
        texts += [plain, built, _filled(_joined(full)) if full != plain else full, _filled(built)]     # (twice: a name can stand for another)
    x = _GOES_ON.sub(' ', t).replace('\\"', '"').replace('^', '')
    if _OPENS.search(x):                                                # (what is handed over begins a line of its own there)
        x = _OPENS.sub('\n', x)
        texts.append(_SHORT.sub(lambda m: m[1] + SHORT[m[2]], x).replace('^', '').replace('`', ''))
    rows = []
    if '""' in t and _SHELL_NAME.search(t):                             # VBScript writes a quote in a string twice: Run "cmd /c ""a b"""
        rows = [x.replace('""', '"') for x in t.splitlines() if '""' in x and len(x) < 20000]
    if 'wscript.shell' in t:                                            # c = "...", and then Run "cmd /c " & c: it begins a line of its own
        rows += [m[1].replace('""', '"') for m in itertools.islice(_VBS_SET.finditer(t), 500)]
    if rows:
        x = '\n'.join(rows)
        texts += [x, _SHORT.sub(lambda m: m[1] + SHORT[m[2]], x)]
    hits = set()
    for x in dict.fromkeys(texts):
        yield
        seen = {}
        hits |= {i for i, rule in enumerate(RULES) if i not in hits and E.rule_hit(rule[2], x, seen)}
    return [RULES[i][:2] for i in sorted(hits)]


def table_signs(text, rules):
    """[(points, reason)] of the rules of another language (PY_RULES, JS_RULES) in a text in lower case."""
    seen = {}
    return [(pts, why) for pts, why, rx in rules if E.rule_hit(rx, text, seen)]


# What other files hand to a shell: the settings of a scheduled task or of a build, the install script of a package, and calls in a
# language of their own. Only the command itself is rated, never the text around it, where the same words can mean anything.
_LITERAL = '|'.join([q * 3 + '[^%s]{0,20000}+(?:%s(?!%s%s)[^%s]{0,20000}+){0,200}' % ((q,) * 5) + q * 3 for q in '"\''] +
                    [q + r'[^%s\\%s]{0,20000}+(?:\\[\s\S][^%s\\%s]{0,20000}+){0,2000}' % (q, end, q, end) + q for q, end in (('"', r'\n'), ("'", r'\n'), ('`', ''))] +
                    [r'\[\[[^\]]{0,20000}+(?:\](?!\])[^\]]{0,20000}+){0,200}\]\]'])
_LITERALS = re.compile(r'(?:[\s\[({,+&.]{0,20}(?:[\w@.$%]{1,40}\s{0,5}[+&,.]{1,2}\s{0,5})?[rbfu]{0,2}(' + _LITERAL + '))', re.I)
_STARTER = re.compile(r'\b(?:shell_exec|passthru|proc_open|system|os\.(?:system|popen|execute|startfile|spawn\w{1,3}|exec\w{1,3})|io\.popen|subprocess\.\w{3,20}|popen|check_(?:call|output)|exec|execsync|execfile|'
                   r'execfilesync|execasync|execpromise|execa|spawn|spawnsync|create_subprocess_\w{4,5}|winexec|createprocess\w?|run_?(?:cmd|command|powershell|ps|shell)|run|runas|runwait|runaswait|shellexecute(?:wait|a|w|ex)?)\s{0,5}(?=\()', re.I)
_BARE_STARTER = re.compile(r'\b(?:commandline|system|exec|spawn)[ \t]{1,10}(?=["\'\[])', re.I)
_CALL_NAME = re.compile(r'\(\s{0,5}\[?\s{0,5}([a-z_$][\w$]{0,40})\s{0,5}[,)\]]', re.I)
_SET_TO = re.compile(r'(?<![\w$.])([a-z_$][\w$]{0,40})\s{0,5}:?=\s{0,5}(?=[\["\'`(]|[rbfu]{1,2}["\'])', re.I)
_AHK_RUN = re.compile(r'^[ \t]*(?:run|runwait)[ \t]*,?[ \t]*(?!\()([^\n]{4,8000})', re.I | re.M)
_AHK_NAME = re.compile(r'%[ \t]{0,3}(\w{1,40})\b')
# `cmd ...` in PHP, Ruby and Perl, %x(...) in Ruby, qx{...} and system(q{...}) in Perl
_TICKS = re.compile(r'(?<![\\`\w])`([^`\n]{8,8000})`|(?:(?<![\w%])%x|\bqx|\b(?:system|exec)\s{0,3}\(?\s{0,3}qq?)\s{0,2}(?:\{([^\n]{8,8000})\}|\(([^\n]{8,8000})\)|\[([^\n]{8,8000})\]|([/|!~#])([^\n]{8,8000}?)\5)')
_NOTE = re.compile(r'^[ \t]*(?:#|//|\*|/\*)[^\n]*', re.M)
# $f("...") and os["exe" .. "cute"]("..."): a function whose name is only put together when it runs
_BY_NAME = {'php': re.compile(r'(?<![\w>:])\$\w{1,40}\s{0,3}(?=\(\s{0,3}["\'])'), 'lua': re.compile(r'\b(?:os|io|_G)\s{0,3}\[[^\]\n]{1,100}\]\s{0,3}(?=\(\s{0,3}(?:["\']|\[\[))')}
_GETATTR = re.compile(r'\bgetattr\(\s{0,3}([\w.]{1,60})\s{0,3},\s{0,3}((?:["\']\w{0,30}["\']\s{0,3}(?:\+\s{0,3})?){1,20})\)')
_CDATA = re.compile(r'<!\[cdata\[|\]\]>', re.I)
_TASK = re.compile(r'<command>([^<]{1,4000})</command>\s{0,200}(?:<arguments>([^<]{0,40000})</arguments>)?', re.I)
_BUILD = re.compile(r'<exec\b[^<>]{0,2000}?\bcommand\s{0,5}=\s{0,5}(?:"([^"]{1,40000})"|\'([^\']{1,40000})\')|<(?:pre|post|prelink)(?:build|link)?event>\s{0,200}(?:<command>)?([^<]{1,40000})<', re.I)
_PS_XML = re.compile(r'<((?:get|set)?scriptblock|script)>([^<]{1,200000})</\1>', re.I)
_CONSOLE = re.compile(r'<task\b[^<>]{0,1000}?\bcommand\s{0,5}=\s{0,5}"([^"<>]{1,2000})"[^<>]{0,1000}>\s{0,200}<commandline\b[^<>]{0,1000}?\bparams\s{0,5}=\s{0,5}"([^"<>]{1,20000})"', re.I)
_JSON_TEXT = r'"((?:\\.|[^"\\\n]){1,40000})"'
_JSON_SCRIPTS = re.compile(r'"scripts"\s{0,20}:\s{0,20}\{((?:[^{}"]|"(?:\\.|[^"\\\n])*+")*+)\}')
_JSON_TASKS = re.compile(r'"(?:scripts|tasks)"\s{0,20}:\s{0,20}\{((?:[^{}"]|"(?:\\.|[^"\\\n])*+")*+)\}')
_JSON_COMMAND = re.compile(r'"(?:command|\w{0,20}command|program|runtimeexecutable)"\s{0,20}:\s{0,20}' + _JSON_TEXT + r'(?:\s{0,20},\s{0,20}"(?:args|runtimeargs)"\s{0,20}:\s{0,20}\[((?:[^\[\]"]|"(?:\\.|[^"\\\n])*+"){0,2000})\])?', re.I)
_JSON_FILES = ('package.json', 'tasks.json', 'launch.json', 'settings.json', 'settings.local.json', 'mcp.json', '.mcp.json', 'hooks.json', 'devcontainer.json')
_CODE = re.compile(r'<(code|\w{1,20}:script)\b[^<>]{0,300}>', re.I)
LANGUAGES = {'py', 'pyw', 'js', 'mjs', 'cjs', 'lua', 'au3', 'ahk', 'ts', 'mts', 'cts', 'php', 'rb', 'pl', 'gradle', 'groovy'}
# a line of a Linux script that starts one of Windows' own tools (Git, WSL and build machines run these on Windows)
_SHELL_LINE = re.compile(r'^[^\n#]{0,200}?\b(?:powershell|pwsh|cmd|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|reg|wmic|msiexec)(?:\.exe)?[ \t][^\n]{4,20000}', re.I | re.M)
# Commands that Windows itself runs while it is being set up: a provisioning package (.ppkg) and the answers for Windows' setup (unattend.xml)
_SETUP = re.compile(r'<parm\b(?=[^<>]{0,300}?\bname\s{0,5}=\s{0,5}["\'][^"\'<>]{0,200}commandline)[^<>]{0,300}?\bvalue\s{0,5}=\s{0,5}(?:"([^"<]{1,20000})"|\'([^\'<]{1,20000})\')|'
                    r'<commandline>\s{0,200}([^<]{1,20000})</commandline>|'
                    r'<runsynchronouscommand\b(?:(?!</runsynchronouscommand)[\s\S]){0,3000}?<path>\s{0,200}([^<]{1,20000})</path>', re.I)
MARKUP = {'user', 'plist', 'xml', 'provxml', 'csproj', 'vbproj', 'fsproj', 'vcxproj', 'proj', 'targets', 'props', 'xsl', 'xslt', 'ps1xml', 'msc', 'cdxml', 'xaml', 'wsb'}
# Build files, hooks of Git and settings, which hand whole lines to a shell; and program code that names the shell and its words in quotes
LINES = {'makefile', 'gnumakefile', 'justfile', '.justfile', 'cmakelists.txt', 'taskfile.yml', 'taskfile.yaml', '.gitconfig', '.gitmodules', 'post-checkout', 'post-commit', 'post-merge', 'post-rewrite',
         'pre-commit', 'pre-push', 'pre-rebase', 'commit-msg', 'prepare-commit-msg', 'mk', 'mak', 'cmake', 'just',
         'setup.cfg', 'tox.ini', 'pipfile', 'procfile', 'tf', 'service', 'desktop', 'yml', 'yaml', 'dockerfile', 'toml', '.npmrc', 'npmrc', 'nsi', 'nsh', 'iss', 'rdp', 'pssc', 'psrc'}
QUOTES = {'rs', 'go', 'java', 'kt', 'kts', 'scala', 'nim', 'nims', 'fsx', 'csx', 'linq', 'r', 'jl', 'tcl', 'vim', 'el', 'bzl', 'bazel', 'sublime-build', 'swift', 'dart',
          'cs', 'vb', 'mof', 'gd', 'applescript', 'gyp', 'jsx', 'jsxinc', 'ms', 'mcr', 'mel', 'lsp', 'mnl'}      # (also Godot, Adobe programs, 3ds Max, Maya and AutoCAD)
# What an assistant (an AI that may use the PC) reads as its instructions: the blocks of code in it, and lines that begin with a shell
TOLD = {'skill.md', 'agents.md', 'claude.md', 'gemini.md', 'copilot-instructions.md', '.cursorrules', '.windsurfrules', '.clinerules', 'mdc'}
_BLOCK = re.compile(r'^[ \t]{0,12}(`{3,8}|~{3,8})[ \t]{0,4}([\w+-]{0,20})[^\n]{0,200}\n([\s\S]{0,40000}?)^[ \t]{0,12}\1', re.M)
_SIGMA = re.compile(r'^logsource:[ \t]*\r?\n[\s\S]*?^detection:[ \t]*\r?$', re.M)
_WINDOWS_BLOCK = {'', 'powershell', 'ps1', 'pwsh', 'ps', 'cmd', 'bat', 'batch', 'console', 'shell', 'sh', 'bash', 'text', 'txt'}
LIKE = {'jenkinsfile': 'groovy', 'sconstruct': 'py', 'sconscript': 'py', 'wscript': 'py', 'gemspec': 'rb', 'gemfile': 'rb', 'rakefile': 'rb', 'rake': 'rb', 'vagrantfile': 'rb'}
_SHELLS = r'(?:powershell|pwsh|cmd|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|reg|wmic|msiexec|vssadmin|wbadmin|bcdedit|netsh|net|sc)(?:\.exe)?'
_FROM_SHELL = re.compile(r'(?:^|(?<=[\s"\'`=!@(;&|]))(?:[^\s"\'`]{0,80}[\\/])?' + _SHELLS + r'[ \t][^\n]{4,20000}', re.I | re.M)
_SHELL_WORD = re.compile(r'(["\'`])(?:[^"\'`\n]{0,80}[\\/])?(' + _SHELLS + r')\1', re.I)
_SHELL_TEXT = re.compile(r'(?=(?<!\\)["`]{1,3}(?:[^\s"\'`]{0,80}[\\/])?' + _SHELLS + r'\s)', re.I)
_NEXT = re.compile(r'(?:[\s\[\](){},+&.:!@%#]|\b(?:args?|arg|new|string|str|array|arrayof|listof|of|vec|r|run|quoted)\b){0,40}(?=["\'`])', re.I)
_ONE = re.compile(r'"(?:[^"\\]|\\[\s\S]|""){0,20000}+"|\'(?:[^\'\\]|\\[\s\S]){0,20000}+\'|`[^`]{0,20000}+`')
_REMARK = re.compile(r'^[ \t]*(?://|\*|/\*|--|;|#(?!!)|")[^\n]*', re.M)
_XML_SHELL = re.compile(r'(?:>|=\s{0,3}["\'])\s{0,20}(?:[^<>"\'\n]{0,80}[\\/])?(' + _SHELLS + r')\s{0,20}(?=[<"\'])', re.I)
_XML_ENDS = re.compile(r'</(?:exec|configuration|service|(?:\w{1,20}:)?objectdataprovider|java|execution)\s{0,5}>', re.I)
_XML_WORDS = re.compile(r'\b(?:line|value|arguments)\s{0,3}=\s{0,3}(?:"([^"<]{1,20000})"|\'([^\'<]{1,20000})\')|>\s{0,200}([^<>\s][^<>]{0,20000})<', re.I)


def build_kind(name):
    """How handed() reads a file that builds a project or belongs to its tools: 'lines', 'quotes', 'told', the ending of a language, or ''."""
    base, ext = name.replace('\\', '/').rpartition('/')[2].lower(), E.ext_of(name)
    if base in TOLD or ext in TOLD:
        return 'told'
    key = next((x for x in (base, ext) if x in LINES or x in QUOTES or x in LIKE), '')
    return LIKE.get(key) or ('lines' if key in LINES else 'quotes' if key else '')


# Settings of tools for programmers that start what stands in them: Visual Studio, Nx, nodemon, Turborepo, dev containers, editors
SETTINGS = {'launchsettings.json', 'project.json', 'nx.json', 'workspace.json', 'nodemon.json', 'turbo.json', 'devcontainer.json', '.devcontainer.json', 'settings.json',
            'claude_desktop_config.json', 'mcp_config.json', 'gemini-extension.json'}
HAND_SHELLS = SETTINGS | set(_JSON_FILES) | {'composer.json', 'deno.json', 'deno.jsonc'}       # (their commands for Linux and macOS: unixcode.handed)
_PIECE = re.compile(r'"([^"<>]{8,20000})"|>([^<>]{8,20000})<')


def markup_texts(text):
    """The values and texts of an XML file, one on each line, as the program that reads it gets them."""
    return '\n'.join(html.unescape(m[1] or m[2]).strip() for m in itertools.islice(_PIECE.finditer(text), 20000))


def _plain_line(x):
    """A line of a build file as the shell gets it: without what only the build file needs."""
    x = x.replace('$$', '$').replace('\\$', '$').replace('`$', '$')
    return x.replace('\\"', '"').replace('\\\\', '\\') if '\\"' in x else x


def _shell_lines(text, quoted):
    """What a build file, a hook or program code gives to a shell of Windows."""
    out = []
    if quoted and '//go:generate' in text:                              # (a remark that is run)
        out += [_plain_line(x[0]) for m in itertools.islice(re.finditer(r'^//go:generate[ \t]([^\n]{8,8000})', text, re.M), 100) for x in _FROM_SHELL.finditer(m[1])]
    if not quoted:
        out += [_plain_line(m[0]) for m in itertools.islice(_FROM_SHELL.finditer(re.sub(r'^[ \t]*#(?!!)[^\n]*', '', text, flags=re.M)), 500)]
    if quoted or '"' in text:
        text = _REMARK.sub('', text) if quoted else text
        for m in itertools.islice(_SHELL_WORD.finditer(text), 500):     # Command::new("cmd").args(["/C", "..."])
            words, i = [m[2]], m.end()
            while len(words) < 20 and (gap := _NEXT.match(text, i)) and (x := _ONE.match(text, gap.end())):
                words.append(_unquoted(x[0]).replace('\\$', '$'))
                i = x.end()
            if len(words) > 1:
                out.append(' '.join(words))
        for m in itertools.islice(_SHELL_TEXT.finditer(text), 500):     # system("powershell ...")
            if x := _ONE.match(text, m.end()):
                out.append(_unquoted(x[0]).replace('\\$', '$'))
    return out


def setup_commands(text):
    """[command] that Windows runs by itself because a provisioning package or the answers for its setup say so."""
    return [next(x for x in m.groups() if x).strip() for m in itertools.islice(_SETUP.finditer(text), 200)] if 'command' in text.lower() else []


def _xml_shells(text):
    """What Ant, Maven, a service file or a window (XAML) gives to a shell: <exec executable="cmd"><arg line="/c ..."/></exec>"""
    out, low = [], text.lower()
    for m in itertools.islice(_XML_SHELL.finditer(text), 200) if any(x in low for x in ('<exec', 'objectdataprovider')) else ():
        end = _XML_ENDS.search(text, m.end(), m.end() + 40000)
        words = [a or b or c for a, b, c in _XML_WORDS.findall(text, m.end(), end.start() + 1 if end else m.end() + 4000)][:20]
        if words:
            out.append(m[1] + ' ' + ' '.join(x.strip() for x in words))
    return out


# Code in a build file or a style sheet that Windows' own tools compile and run
CODE_RULES = [
    (45, 'puts machine code into memory and starts it', Every(r'\bvirtual~~(?:alloc|protect)(?:ex)?\b', r'\bcreate(?:remote)?thr~~ead\b|getdelegateforfunction~~pointer|queueuser~~apc|\benum\w{1,30}\(', r'\bmarshal\.co~~py\b|writeprocess~~memory|rtlmove~~memory')),
    (45, 'loads a hidden program into memory', N(r'\bassembly\.lo~~ad\(', (300, 'any'), r'frombase64~~string|downloadda~~ta|gzipst~~ream|deflatest~~ream')),
]

# C# that a script compiles while it runs (Add-Type) and what comes with it. RULES above see the calls of Windows that stand in both
# languages; these are for the names that only C# has, or that PowerShell writes in another way.
CS_CODE = re.compile(_c(r'\bdll~~import\b|\badd-~~type\b|csharpcode~~provider|\busing system\b'))
CS_FETCH = r'\.download~~(?:file|data|string)(?:async|taskasync)?\(|\.getbytearray~~async\('
CS_START = r'\bprocess\.st~~art\(|\bprocessstart~~info\b'
CS_RULES = CODE_RULES + [
    (45, 'puts machine code into memory and starts it', (
        Every(r'\bvirtual~~(?:alloc|protect)(?:ex)?\b', r'getdelegateforfunction~~pointer|\benum\w{1,30}\('),
        Every(r'\b(?:nt|zw)(?:allocatevirtual~~memory|mapviewof~~section|createsec~~tion|protectvirtual~~memory)\b',
              r'\b(?:(?:nt|zw)(?:createthr~~eadex|queueapc~~thread|writevirtual~~memory)|rtlcreateuser~~thread)\b'))),
    (45, 'loads a hidden program into memory', N(
        CS_FETCH + r'|frombase64~~string\(|gzipst~~ream|deflatest~~ream|createdecr~~yptor\(', (600, 'any'), r'\bassembly\.lo~~ad\(\s{0,5}(?![\s"$@])', first=1)),
    (45, 'takes commands over the network (remote shell)', Every(
        r'\btcpcl~~ient\b|\btcplist~~ener\b|\bnew\s{1,5}(?:system\.net\.sockets\.)?soc~~ket\(|clientweb~~socket|named~~pipe(?:client|server)stream', r'redirectstandard~~input\s{0,3}=\s{0,3}true')),
    (45, 'reads the passwords saved in your browser', Every(r'\blogin~~ data\b|\bos_cr~~ypt\b|\\cook~~ies\b', r'protected~~data\.unpro~~tect\(|\bcryptunprotect~~data\b')),
    (25, 'downloads a file and opens it', N(CS_FETCH, (400, 'any'), r'\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta|msi)\b', (600, 'any'), CS_START)),
    (25, 'watches the clipboard for wallet addresses', Every(
        r'clipboard\.gette~~xt\(|\bgetclipboard~~data\b', r'bc1|\[13\]\[|0x\)?\[a-f', r'clipboard\.sette~~xt\(|clipboard\.setdata~~object\(|\bsetclipboard~~data\b')),
    # (the first disk, which Windows starts from. To read it is what every tool for the health of disks does)
    (45, 'overwrites the start of the disk', Every(r'\\physical~~drive0\b', r'\bwrite~~file\(\s{0,5}\w{1,40}\s{0,5},')),
    (25, 'can overwrite a whole disk', Every(r'\\physical~~drive', r'\bwrite~~file\(\s{0,5}\w{1,40}\s{0,5},')),
    (25, 'makes Windows crash on purpose', R(r'\b(?:nt|zw)raisehard~~error\b|\brtlsetprocessis~~critical\b')),
    (25, 'takes over the rights of a part of Windows', Every(
        r'\bduplicatetok~~en(?:ex)?\b', r'\bcreateprocess(?:withtok~~en|asus~~er)\w?\b|\bimpersonatelogged~~onuser\b|\bsetthread~~token\b', r'\b(?:winlo~~gon|ls~~ass|trusted~~installer|serv~~ices)\b')),
]

# What the code of a finished .NET program does (netcode.py): its calls in the look of C#, and behind them all texts in it. Libraries
# and tools hold many such words, so these ask for more than the rules for a script.
NET_SEND = r'\bwebclient\.upload~~\w{4,12}\(|\bsmtpclient\.se~~nd\(|\bhttpclient\.post~~async\(|' + WEBHOOK
NET_MEMORY = r'\bvirtual~~(?:alloc|protect)(?:ex)?\((?![^\n]{0,400}"[24]"(?:, "[^"\n]{0,40}")?\)\n)'     # (2 and 4: memory for data only)
NET_LOADS = r'\b(?:assembly|appdomain)\.load_by~~tes\('
NET_INTO = r'\b(?:write~~processmemory|(?:nt|zw)write~~virtualmemory)\b'
NET_FETCH = r'\bwebclient\.download~~data\w{0,12}\(|\bhttpclient\.getbytearray~~async\('
WATCHERS = r'"(?:task~~mgr|process~~hacker|proc~~exp(?:64)?|proc~~mon(?:64)?|wire~~shark|sys~~informer|system~~informer|dn~~spy|x64~~dbg|olly~~dbg|fiddler|reg~~edit|tcp~~view|auto~~runs)(?:\.exe)?"'
# Bytes that are put into memory. Not those that are read from it (the place to begin comes third there), and not a command of a few
# bytes that stands in the program: that is how programs ask the processor for its clock and its kind.
NET_PUTS = r'\bmarshal\.co~~py\((?!"%unknown", "%unknown", "\d)(?!"(?!%unknown)[^"\n]{1,80}", "\d{1,2}", )'
NET_RULES = [
    (45, 'puts machine code into memory and starts it', (
        Every(NET_MEMORY, r'\bcreate~~thread\(|\bqueueuser~~apc\(|\benum(?:windows|systemlocales\w?|calendarinfo\w{0,3}|desktops\w?|fonts\w?|childwindows|uilanguages\w?|timeformats\w?)\(',
              NET_PUTS),
        Every(NET_MEMORY, r'getdelegateforfunction~~pointer\(', NET_PUTS, CS_FETCH + r'|frombase64~~string\('),
        Every(r'\b(?:nt|zw)(?:allocatevirtual~~memory|mapviewof~~section|createsec~~tion|protectvirtual~~memory)\b',
              r'\b(?:(?:nt|zw)(?:createthr~~eadex|queueapc~~thread|writevirtual~~memory)|rtlcreateuser~~thread)\b'))),
    # (functions of Windows that are looked up by their names while the program runs)
    (45, 'puts machine code into memory and starts it', Every(
        r'\bgetproc~~address\([^\n]{0,200}"virtual~~(?:alloc|protect)(?:ex)?"\)', r'\bgetproc~~address\([^\n]{0,200}"(?:create~~thread|queueuser~~apc)"\)',
        r'getdelegateforfunction~~pointer\(', NET_PUTS, NET_FETCH + r'|frombase64~~string\(')),
    (45, 'encrypts your files and asks for money', Every(
        r'\bsymmetricalgorithm\.create~~encryptor\(|\baes\.create\(|\b(?:rijndaelmanaged|aescryptoserviceprovider|aesmanaged)\(', r'\bdirectory\.(?:get|enumerate)files\(',
        r'\bfiles?\s(?:have\sbeen|are|were)\s(?:\w+\s){0,2}encr~~ypted', r'bit~~coin|mon~~ero|\bbtc\b|\.oni~~on\b|\bran~~som\b', r'\bfile\.(?:delete|writeallbytes|move)\(|\ncopy "')),
    (25, 'looks for the antivirus and is steered from outside', Every(
        r'security~~center2\b', r'\bantivirus~~product\b', r'\btcpclient(?:\.conn~~ect)?\(|\bsocket\.conn~~ect\(|' + WEBHOOK,
        r'\bgraphics\.copyfrom~~screen\(|\bcapcreatecapture~~window\w?\(|\bgetasynckey~~state\(|\bsetwindows~~hookex\w?\(|\bgetforeground~~window\(|\bmcisend~~string\w?\(|\blogin~~ data\b')),
    (25, 'writes a program that is hidden in its texts to the disk', Every(
        r'\n"tv(?:qq|pq|oa|ro)[a-z0-9+/]{16}', r'\bfile\.writeall~~bytes\("[^"\n]{0,1000}\.(?:exe|dll|scr)"\)', r'\bprocess\.sta~~rt\(')),
    # (an installer may do the same with a copy in the folder for temporary files)
    (25, 'copies itself elsewhere and removes the first copy', Every(
        r'\ncopy "%~f0" "%(?:appdata|localappdata|programdata|public|userprofile)%\\[^"\n]{0,300}\.(?:exe|scr|com)"', r'\bdel\b[^\n]{0,60}%~f0')),
    (45, 'starts a program and puts other code in the place of it', Every(
        r'\b(?:(?:nt|zw)unmapview~~ofsection|(?:wow64)?setthread~~context)\b', NET_INTO, r'\bcreate~~process(?:as~~user|withtoken)?\w?\b')),
    # (the new program stands still until the code for it is there, and is then woken up)
    (45, 'starts a program and puts other code in the place of it', Every(
        r'\bcreate~~process(?:as~~user|withtoken|withlogon)?\w?\b',
        NET_INTO, r'\b(?:queueuser~~apc2?|(?:nt|zw)queueapc~~thread(?:ex)?)\b', r'\b(?:(?:nt|zw)?resume~~thread|(?:nt|zw)alertresume~~thread|(?:nt|zw)testalert)\b')),
    # (loaded first, then asked for where it starts: large libraries have the same calls in places that belong to different things)
    (45, 'loads a hidden program into memory', near(
        1500, NET_LOADS, r'\bassembly\.get_entry~~point\(', r'\bmethodbase\.inv~~oke\(', r'\bwebclient\.download~~data\w{0,12}\(|\bhttpclient\.getbytearray~~async\(|frombase64~~string\(', order=(0, 1))),
    # (the same with any way to start it, in one method and those that it calls: netcode.py, loader)
    (45, 'loads a hidden program into memory', R(r'\nloads_and_st~~arts\("(?:decr~~ypted|fetched|text|own way)"')),
    # (added to the program as a module of its own: what a well-known free packer does, for honest programs and for others)
    (25, 'loads a program into memory and starts it', R(r'\nadds_and_st~~arts\("(?:decr~~ypted|fetched|text|own way)"')),
    (25, 'loads a program into memory and starts it', near(1500, NET_LOADS, r'\bassembly\.get_entry~~point\(', r'\bmethodbase\.inv~~oke\(', order=(0, 1))),
    (45, 'takes commands over the network (remote shell)', Every(
        r'\btcpclient(?:\.conn~~ect)?\(|\bsocket\.conn~~ect\(', r'set_redirectstandard~~input\("1"\)', r'\bprocess\.sta~~rt\("[^"\n]{0,60}\b(?:c~~md|power~~shell)(?:\.exe)?"')),
    (45, 'reads the passwords saved in your browser', Every(
        r'\blogin~~ data\b', r'\bencrypted_~~key\b|\blocal ~~state\b|\bos_cr~~ypt\b|\\user ~~data\b', r'protected~~data\.unpro~~tect\(|\bcryptunprotect~~data\(')),
    # (the same files named in a program that reports to a chat, whatever it opens them with)
    (45, 'reads the passwords saved in your browser', Every(WEBHOOK, r'\blogin~~ data\b|\blogins\.js~~on\b', r'\bencrypted_~~key\b|\bos_cr~~ypt\b|\bkey4\.d~~b\b|\bpk11sdr_de~~crypt\b')),
    (45, 'records the keyboard and sends it away', Every(
        r'\bsetwindows~~hookex\w?\("13"|\bgetasynckey~~state\(', r'\bgetforeground~~window\(', NET_SEND)),
    (25, 'downloads a file and opens it', Same(r'\bwebclient\.download~~file\w{0,12}\("[^"\n]{1,2000}", "([^"\n]{0,300}\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta))"', 4000, r'\bprocess\.sta~~rt\("([^"\n]{1,300})"')),
    (25, 'watches the clipboard for wallet addresses', Every(r'\bclipboard\.gette~~xt\(', r'bc1\b|\[13\]\[|0x\)?\[a-f', r'\bclipboard\.set(?:te~~xt|dataobject)\(')),
    (45, 'switches off the script check of Windows (AMSI)', Every(r'\bam~~si\.dll\b', r'\bamsi~~(?:scanbuffer|initialize|scanstring|opensession)\b', r'\bvirtual~~protect(?:ex)?\(|\b(?:nt|zw)protectvirtual~~memory\(', r'\bmarshal\.co~~py\(|\bmarshal\.write~~byte\(|' + NET_INTO)),
    (25, 'closes the tools that would show it', Every(WATCHERS + r'[\s\S]{1,4000}?' + WATCHERS, r'\bprocess\.getprocesses~~byname\(', r'\bprocess\.ki~~ll\(')),
    (25, 'makes Windows crash on purpose', R(r'\b(?:nt|zw)raisehard~~error\(|\brtlsetprocessis~~critical\(')),
    (45, 'overwrites the start of the disk', Every(r'\\physical~~drive0\b', r'\bwrite~~file\(')),
    (25, 'reads crypto wallets', Every(WALLET, NET_SEND)),
    (45, 'goes after the sessions of Discord and sends them away', Every(r'lev~~eldb', SESSIONS, NET_SEND)),
]


def net_signs(p):
    """[(points, reason)] for a .NET program that netcode.py has read."""
    text = '\n'.join([''] + list(p.commands) + list(p.shown) + ['"' + x + '"' for x in p.said()]).lower()
    out = {}
    for pts, why in table_signs(text, NET_RULES):
        out[why] = max(pts, out.get(why, 0))
    return [(pts, why) for why, pts in out.items()]


_CS_RUN = re.compile(r'\bprocess\.start\(\s{0,5}(?:new\s{1,5}(?:[\w.]{1,40}\.)?processstartinfo\()?|\bnew\s{1,5}(?:[\w.]{1,40}\.)?processstartinfo\(')
_CS_FILE = re.compile(r'\bfilename\s{0,5}=\s{0,5}(?=")')
_CS_ARGS = re.compile(r'\barguments\s{0,5}=\s{0,5}(?=")')


def csharp_signs(text):
    """[(points, reason)] of CS_RULES in a script, and of the commands that its C# code starts."""
    text = text.lower()
    if not E.present(CS_CODE, text):                                    # (speed only: its plain words first)
        return []
    import apicalls
    commands = apicalls.commands('cs', text)                            # what it does without a command
    text = text.replace('@"', '"')
    out = {}
    for x in dict.fromkeys((text, E.unbuild_strings(text))):
        for pts, why in table_signs(x, CS_RULES):
            out[why] = max(pts, out.get(why, 0))
        commands += [_said_at(x, m.end()) for m in itertools.islice(_CS_RUN.finditer(x), 200)]
        args = [(m.start(), m.end()) for m in itertools.islice(_CS_ARGS.finditer(x), 200)]
        for m in itertools.islice(_CS_FILE.finditer(x), 200):
            after = next((end for start, end in args if m.end() < start < m.end() + 600), 0)
            commands.append(_said_at(x, m.end()) + (' ' + _said_at(x, after) if after else ''))
    commands = '\n'.join(x for x in dict.fromkeys(commands) if len(x) > 8)[:WINDOW]
    if commands:
        own = E.new_result('')
        E.analyze_script_text(own, commands, single=True)
        for pts, why in _end(_signing(commands)) + [x[:2] for x in own['reasons'] if x[1] in SINGLE]:
            out[why] = max(pts, out.get(why, 0))
    return [(pts, why) for why, pts in out.items()]


def _unquoted(x):
    """What a string in a program says."""
    for q in ('"""', "'''", '[[', '"', "'", '`'):
        if x.startswith(q):
            x = x[len(q):-len(q)]
            break
    return x.replace('\\"', '"').replace("\\'", "'").replace('\\n', '\n').replace('\\r', '').replace('\\t', ' ').replace('\\\\', '\\')


def _said_at(text, i):
    """The strings that follow each other from here on, as the one command they make: ["powershell", "-c", "..."]"""
    out = []
    while len(out) < 40 and (m := _LITERALS.match(text, i)):
        out.append(_unquoted(m[1]))
        i = m.end()
    return ' '.join(out)


def _code_parts(text):
    """[(is it a script for the script host?, code)] of the code inside a build file or a style sheet."""
    out, i, low = [], 0, text.lower()
    while (m := _CODE.search(text, i)) and len(out) < 200:
        end = low.find('</' + m[1].lower() + '>', m.end())
        if end < 0:
            break
        out.append((':' in m[1], html.unescape(text[m.end():end])))
        i = end
    return out


def handed(name, text, most=200):
    """[command] that a file which is no script of Windows itself hands to a shell or to another program."""
    ext, out = E.ext_of(name), []
    base = name.replace('\\', '/').rpartition('/')[2].lower()               # (in an archive the name comes with its folders)
    kind = build_kind(name) or 'lines' * (ext == '' and name.lower().endswith('config') and '[core]' in text)     # (.git/config)
    if kind in LANGUAGES:
        ext = kind
    if ext in ('yml', 'yaml') and _SIGMA.search(text):                      # (a rule that describes an attack: nothing runs that)
        return []
    if kind == 'told':
        out = [m[3].strip() for m in itertools.islice(_BLOCK.finditer(text), 300) if m[2].lower() in _WINDOWS_BLOCK]
        out += [m[0].strip(' `') for m in itertools.islice(_FROM_SHELL.finditer(_BLOCK.sub('', text)), 300)]
    elif kind in ('lines', 'quotes'):
        out = _shell_lines(text.replace(':s:', ': ') if ext == 'rdp' else text, kind == 'quotes')
    elif ext in LANGUAGES:
        names = set()
        if ext in ('py', 'pyw') and 'getattr(' in text:                 # getattr(os, "sys" + "tem")("...")
            text = _GETATTR.sub(lambda m: m[1] + '.' + re.sub(r'["\'\s+]', '', m[2]), text)
        if ext == 'ahk':
            import undisguise
            text = undisguise.plain_ahk(text)
        if ext in ('php', 'rb', 'pl'):
            out += [next(x for i, x in enumerate(m.groups(), 1) if x and i != 5) for m in itertools.islice(_TICKS.finditer(_NOTE.sub('', text)), 500)]
        if ext in _BY_NAME:
            out += [_said_at(text, m.end()) for m in itertools.islice(_BY_NAME[ext].finditer(text), 1000)]
        if ext in ('gradle', 'groovy', 'rb', 'pl'):             # (these need no brackets round what is run)
            out += [_said_at(text, m.end()) for m in itertools.islice(_BARE_STARTER.finditer(text), 1000)]
        for m in itertools.islice(_STARTER.finditer(text), 5000):
            if x := _said_at(text, m.end()):
                out.append(x)
            elif x := _CALL_NAME.match(text, m.end()):
                names.add(x[1])
        if ext == 'ahk':
            runs = [m[1] for m in _AHK_RUN.finditer(text)]
            out += runs
            names.update(x for y in runs for x in _AHK_NAME.findall(y))
        for m in _SET_TO.finditer(text) if names else ():               # cmd = "..." and then os.system(cmd)
            if m[1] in names and len(out) < 5000:
                out.append(_said_at(text, m.end()))
        if ext in ('gradle', 'groovy', 'rb', 'pl', 'php', 'kt'):            # (a dollar sign in a text of these is written \$)
            out = [x.replace('\\$', '$') for x in out]
        if ext in ('py', 'pyw', 'au3', 'ahk', 'js', 'mjs', 'cjs', 'lua'):   # what it does without a command
            import apicalls
            out = apicalls.commands(ext, text) + out
    elif ext in ('sh', 'bash'):
        out = [m[0].strip() for m in itertools.islice(_SHELL_LINE.finditer(text), 1000)]
    elif ext in MARKUP:
        plain = _CDATA.sub('', text)
        path = '/' + name.replace('\\', '/').lower()
        own = ext in ('user', 'plist') or base.endswith('.run.xml') or '/.idea/' in path      # (Visual Studio, macOS, JetBrains)
        found = [_plain_line(m[0]) for m in itertools.islice(_FROM_SHELL.finditer(markup_texts(plain)), 300)] if own else []
        found += [' '.join(x or '' for x in m.groups()) for m in _TASK.finditer(plain)]
        found += [m[1] or m[2] or m[3] for m in _BUILD.finditer(plain)]
        found += [m[2] for m in _PS_XML.finditer(plain)] if ext in ('ps1xml', 'cdxml') else []
        found += setup_commands(plain) if ext in ('xml', 'provxml') else []
        found += re.findall(r'(?i)<command>([^<]{1,8000})</command>', plain)[:50] if ext == 'wsb' else []
        found += _xml_shells(plain) if ext in ('xml', 'xaml') else []
        found += [m[1] + ' ' + m[2] for m in _CONSOLE.finditer(plain)] if ext == 'msc' else []
        found += [code for script, code in _code_parts(plain) if script]
        out = [html.unescape(x) for x in found]
    elif base in ('composer.json', 'deno.json', 'deno.jsonc'):
        for m in _JSON_TASKS.finditer(text):
            out += [_unquoted('"' + x + '"') for x in re.findall(r'[:\[,]\s{0,20}' + _JSON_TEXT, m[1])]
    elif ext in ('json', 'code-workspace') and (base in _JSON_FILES or ext != 'json'):
        for m in _JSON_SCRIPTS.finditer(text):
            out += [_unquoted('"' + x + '"') for x in re.findall(r':\s{0,20}' + _JSON_TEXT, m[1])]
        for m in _JSON_COMMAND.finditer(text):
            out.append(' '.join(_unquoted('"' + x + '"') for x in [m[1]] + re.findall(_JSON_TEXT, m[2] or '')))
    if base in SETTINGS:
        out += _shell_lines(text, True)
    return [x for x in dict.fromkeys(out) if len(x) > 8][:most]


def code_in(name, text):
    """The program code inside a build file or a style sheet, in lower case."""
    return '\n'.join(code for _, code in _code_parts(_CDATA.sub('', text))).lower() if E.ext_of(name) in MARKUP else ''


def signs(text):
    """[(points, reason)] of RULES in a text: as it is written, and as the shell reads it. C# in it is read with rules of its own."""
    out = _end(_signing(text))
    more = csharp_signs(text)
    return list(out) + [x for x in more if x[1] not in {y[1] for y in out}] if more else out


def add_signs(r, *texts):
    """Adds the signs in the texts to a result that the rules of engine.py have rated already."""
    for text in texts:
        for part in pieces(text):
            for pts, why in signs(part):
                E.add(r, pts, why)
    once(r)


def once(r):
    """Counts one act once in a result, however many rules saw it: a download that is run, a hidden script that is set to start
    with Windows, and the disguise of a text that was read in several ways."""
    why = [x[1] for x in r['reasons']]
    drop = set()
    fetched = [x for x in dict.fromkeys((E.SCRIPT_RULES[0][1], *(x[1] for x in RULES if x[1] in DOWNLOADS))) if x in why]
    if fetched:
        drop |= {*fetched[1:], E.DOWNLOAD_AND_STARTS[1]}
    if STARTS in why:
        drop |= {E.SCRIPT_RULES[3][1], E.SCRIPT_RULES[1][1]}
    for start in ('heavily disguised code', 'the disguise hides commands'):
        same = sorted((x[0], len(x[1]), x[1]) for x in r['reasons'] if x[1].startswith(start))
        drop |= {x[2] for x in same[:-1]}
    r['reasons'][:] = [x for x in r['reasons'] if x[1] not in drop]


def is_form(reason):
    """Whether a reason only says how code was written or started, and not what it does."""
    return reason in FORM or reason.startswith('heavily disguised code')


def _told(r):
    """(level, [(points, reason)]) of a result that is worth telling, the strongest reason first, or None."""
    once(r)
    why = sorted(((p, t) for p, t, _ in r['reasons'] if p > 0 and not is_form(t)), key=lambda x: -x[0])
    points = sum(p for p, _ in why)
    if points < 20 and not any(t.startswith(SINGLE) for _, t in why):
        return None
    return ('high' if points >= 45 else 'medium'), why


def _analyze(r, part):
    """E.analyze_command. One of its patterns looks at the rest of a word again for each address in it, so a word made of
    addresses only is cut."""
    E.analyze_command(r, _GLUED.sub(' ', part) if part.count('://') > 200 else part)


def from_the_maker(texts):
    """Do these texts of one command fetch nothing but what lies at a maker's own address, written plainly?"""
    return not any(re.search(r'\w[`^]\w|\w(["\'])\1\w', x) for x in texts) and all(E.makers_own_download(x.lower()) for x in texts)


def rating(text):
    """rate(), as a generator that stops after each piece of a long text, so that its caller can do something else in between."""
    text = (E.V.unpacked(text) or text).replace('\r', '\n')
    while '\n\n' in text:                                               # (many times faster than a pattern)
        text = text.replace('\n\n', '\n')
    r = E.new_result('process')
    yield
    clean = (yield from tidy(text)) if _UNTIDY.search(text) or ' ' * 200 in text else text
    for whole in dict.fromkeys((text, clean)):
        for part in pieces(whole):
            _analyze(r, part)
            for pts, why in (yield from _signing(part)):
                E.add(r, pts, why)
            yield
    if any(x[1] == E.SCRIPT_RULES[14][1] for x in r['reasons']):
        # A program loaded from a file that the text names: that one is checked as a file (loaded_files)
        named = sum(bool(path) and shut and path.lower().endswith(('.dll', '.exe')) for path, shut in _named(text, 'c:\\', {}))
        if named and named == text.lower().count('assembly]::load'):
            r['reasons'] = [x for x in r['reasons'] if x[1] != E.SCRIPT_RULES[14][1]]
    if any(x[1] in FETCHES for x in r['reasons']) and from_the_maker({text, clean}):
        # an installation as the maker's own page describes it: no reason, as in a file (engine.rate_code)
        r['reasons'] = [x for x in r['reasons'] if x[1] not in FETCHES]
    return _told(r)


def rate(text):
    """(level, [(points, reason)]) of code that does harm, the strongest reason first, or None for all other code."""
    return _end(rating(text))


def rate_file(path, ending, data, sha=''):
    """The result for a script file that was started. ending: what it is run as, whatever its name says; several joined by '+'
    when it is read as more than one kind. sha: the SHA-256 of the whole file when data is only a part of it."""
    r, ctx = E.file_result(path, len(data)), E.new_ctx(seconds=20)
    r['kind'], r['sha256'], name = 'script', sha or hashlib.sha256(data).hexdigest(), r['name']
    full, endings = E.get_text(data, len(data)), ending.split('+')
    texts = [full, E.narrow_text(data, full, len(data))]
    if data[:2] in (b'\xff\xfe', b'\xfe\xff') and {'bat', 'cmd'} & set(endings):                # (cmd.exe does not know this mark)
        texts.append(data[2:].replace(b'\0', b'').decode('latin1').lower())
    shell = bool({*SHELL_ENDINGS} & set(endings))
    if shell:
        texts += [_end(tidy(x)) for x in texts if _UNTIDY.search(x) or ' ' * 200 in x]
    for text in dict.fromkeys(x for x in texts if x):
        parts = [text[i:i + WINDOW] for i in range(0, max(len(text) - LAP, 1), WINDOW - LAP)]
        for part in parts[:1] + parts[:0:-1]:                           # the last ones next: padding is put in front of the code
            if E.out_of_time(ctx):
                E.incomplete(r, 'not all of the script code in this file was checked (time limit)')
                break
            for x in endings:
                r['name'] = 'x.' + x                                    # (the rules ask what kind of script it is)
                E.analyze_script(r, part.encode('utf-8', 'surrogatepass'), r['name'], ctx)
            if shell:
                add_signs(r, part)
    r['name'] = name
    once(r)
    E.ioc_checks(r, path)
    E.finalize(r)
    E.apply_allow(r)
    return r


# A program that is loaded into memory from a file with a name: Load([IO.File]::ReadAllBytes("...")), LoadFile("..."), LoadFrom("...")
_LOADED = re.compile(r'''assembly\]::(?:load\s*+\(\s*+\[(?:system\.)?io\.file\]::readallbytes|(?:unsafe)?load(?:file|from))\s*+\(\s*+'''
                     r'''(?:\(?+\s*+(?:join-path\s++)?["']?(\$\w+(?::\w+)?|\$\{env:[\w()]+\})["']?(?:\s*+[+,]\s*+|\s++))?["']([^"'\n]{1,300})["']((?:\s*+\)){2})?''', re.I)
_FOLDERS = {'temp', 'tmp', 'appdata', 'localappdata', 'programdata', 'public', 'userprofile', 'programfiles', 'programfiles(x86)', 'windir', 'systemroot', 'systemdrive'}


def _named(text, folder, env):
    """(the full path or '', whether the call ends right behind the name) for each program that a text loads into memory by the name
    of its file. Without env only what stands where: the folders that Windows names are taken as known."""
    known = {k.lower(): v for k, v in env.items()} if env else dict.fromkeys(_FOLDERS, 'c:\\x')

    def folder_of(m):
        name = m[1].strip('{}').lower()
        return (folder if name == 'psscriptroot' else known.get(name[4:], '') if name[:4] == 'env:' and name[4:] in _FOLDERS else '') or '?'
    for m in _LOADED.finditer(text):
        path = (m[1] + '\\' if m[1] else '') + m[2]
        path = re.sub(r'\$(\{env:[\w()]+\}|\w+(?::\w+)?)', folder_of, path, flags=re.I).replace('/', '\\')
        if path[:1] == '.' and env and folder:
            path = folder + '\\' + path
        yield os.path.normpath(path) if re.fullmatch(r'[a-z]:\\[^:*?"<>|]{1,400}', path, re.I) else '', bool(m[3])


def loaded_files(text, folder='', env=None):
    """The full paths of the files on this PC that a text loads into memory as programs, as far as their names can be worked out:
    written out, next to the script (folder), or in one of the usual folders (env, else those of Ellis). Opens nothing."""
    paths = [path for path, _ in _named(text, folder, env or os.environ) if path]
    return list({x.lower(): x for x in paths}.values())[:20]


# Words that name a password or a key. (Each begins with plain letters: so the search for them is quick.)
_KEY = (r'(?:pass(?:word|wd|wort|phrase|code|(?<![a-z0-9]pass)(?![a-z]))|pw(?<![a-z0-9]pw)d?(?![a-z])|secret|token(?<!publickeytoken)|'
        + '|'.join(x + '[_-]?key' for x in 'api access account private auth master encryption subscription signing shared'.split()) + ')')
# What is no secret: a variable, a path, an address, a word of the language
_PLAIN = (r'''(?!\$(?:[\w:{}.]{1,80}|\([^"'\s]{1,80}\))["']|%(?:\w{1,40}%|~?\d)|[a-z]:[\\/]|\.{1,2}[\\/]|~[\\/]|\w{2,12}://|'''
          r'''(?:true|false|null|none|nil|undefined|str|string|securestring)(?![^\s"',;)}\]]))''')


def _quoted(q, group):
    """In quotes: one word, or a short phrase without signs of code; when the quote does not end, its first word."""
    return (rf'''[\\`]{{0,2}}{q}{_PLAIN}(?P<{group}>[^\s{q}]{{1,300}}+(?={q}|\Z)|[^{q}\n$(){{}}|;&<>]{{1,100}}+(?={q}|\Z)|'''
            rf'''[^\s"'`;,|&<>(){{}}\]+][^\s{q}]{{0,299}}+)''')


_QUOTED = '(?:' + _quoted('"', 'a') + '|' + _quoted("'", 'b') + r'|""(?P<c>[^\s"]{1,300}+)(?=""))'
# Without quotes: a single word that is no option and no call (or a key in base64, which can start like a path)
_BARE = _PLAIN + r'''(?P<x>[^\s"'`;,|&<>(){}$%@\[\]/\\-][^\s"'`;,|&<>(){}]{0,300}+|/[\w+/]{15,300}+={0,2})'''
_VALUE = '(?:' + _QUOTED + '|' + _BARE + ')'
# password = x, "password": "x", DB_PASSWORD=x, ?token=x, <password>x, key="password" value="x"
_KEYED = re.compile(_KEY + r'''\w{0,12}+(?P<shut>[\\`]{0,2}["']{1,2})?\]?(?:\s{0,3}(?::?={1,3}>?|:(?!:)|-[ci]?eq\b)|(?P<tag>>)|\s{1,5}value\s{0,3}=)(?P<gap>\s{0,3})''' + _VALUE)
_VARIABLE, _CALL = re.compile(r'\$(?:\{(?:\w{1,20}:)?|\w{1,20}:)\Z'), re.compile(r'[\w.]{1,60}+\(')
# Only the last group is the secret. These read a copy in small letters
_SECRETS = [re.compile(x) for x in (
    # -Password x, --token x, -pw x, setx API_KEY x, .Add("X-Api-Key", "x"), sshpass -p x, schtasks ... /rp x
    r'-(?<![\w-]-)-?[\w-]{0,30}?' + _KEY + r'''\w{0,3}+["']?\s{1,5}''' + _VALUE,
    r'''setx\s{1,5}["']?[\w-]{0,30}?''' + _KEY + r'''\w{0,12}+["']?\s{1,5}''' + _VALUE,
    r'''(?:\.add|header)\(\s{0,3}["'][\w-]{0,40}?''' + _KEY + r'''\w{0,12}+["']\s{0,3},\s{0,3}''' + _QUOTED,
    r'(?:sshpass\s{1,5}-p|/rp(?<=\s/rp))\s{1,5}' + _VALUE,
    r'''convertto-securestring["']?[ \t]{1,5}(?:-(?:string|asplaintext|force)[ \t]{1,5}){0,3}''' + _VALUE,
    r'''networkcredential\]?(?:::new)?\(\s{0,5}["'][^"'\n]{0,100}["']\s{0,5},\s{0,5}''' + _QUOTED,
    r'''net1?(?:\.exe)?["']?\s{1,5}user\s{1,5}["']?[^\s"'/|&;<>]{1,64}["']?\s{1,5}(?![/*|&;<>])''' + _VALUE,
    r'''-(?<=\s-)(?:u|-user|-proxy-user)(?![\w-])[\s=]{0,3}["']?[^\s:"'$/\\]{1,64}:(?!\d{1,6}\b)(?P<x>[^\s"'$/\\][^\s"']{0,200}+)''',
    r'''authorization[\\`]{0,2}["']?\]?\s{0,3}[:=,]\s{0,3}[\\`]{0,2}["']?(?:(?:basic|bearer|token|digest|negotiate|apikey)\s{1,3})?+''' + _BARE,
    r'''(?:bearer|basic)\s{1,3}(?=[^\s"']{0,200}?(?:\d|=|[._]\w))(?P<x>[\w.~+/=-]{12,3000}+)''',
    r'''[?&](?:key|sig|signature|code|auth|credential|x-(?:amz|goog)-\w{1,30})=(?P<x>[^\s&"'#$]{6,1000}+)''',
    # user:password@ in an address, and the addresses that are a password themselves. Who gets the data stays to be seen
    r'''://[^\s/:@"'$]{1,100}+:(?P<x>[^\s/@"'$]{1,200}+)(?=@)''', r'''://(?P<x>[^\s/:@"'$.]{20,200}+)(?=@)''',
    r'disc~~ord(?:app)?\.com/api/(?:v\d{1,3}/)?webhooks/\d{1,25}/(?P<x>[\w-]{8,200}+)'.replace('~~', ''),
    r'api\.tele~~gram\.org/(?:file/)?bot\d{1,20}:(?P<x>[\w-]{8,100}+)'.replace('~~', ''),
    r'hooks\.slack\.com/\w{1,20}/\w{1,20}/\w{1,20}/(?P<x>[\w-]{8,100}+)',
    r'-----begin [a-z ]{0,30}private key-----(?P<x>[\w+/=\s\\:,]{1,8000}+)')]
_PIPED = re.compile(r'''["'](?P<x>[^"'\n]{1,300}+)["']\s{0,5}\|\s{0,5}\Z''')                      # 'x' | ConvertTo-SecureString
# Tokens that show what they are (as written: capitals count)
_SHAPES = re.compile(r'(?<![\w-])(?:gh[pousr]_|github_pat_|glpat-|xox[a-z]-|xapp-|AIza|AKIA|ASIA|eyJ|(?:npm_|pypi-|hf_|sk-|[rs]k_live_)(?=[\w-]{0,60}?[0-9A-Z]))'
                     r'(?P<x>[\w-]{14,4000}+(?:\.[\w-]{1,4000}+){0,3})')


def _key_values(t):
    """Where the values of passwords and keys stand in a text in small letters."""
    found, at, find = [], 0, _KEYED.search
    while m := find(t, at):
        kind, i = m.lastgroup, m.start()
        at, start = m.end(), i
        if kind == 'x' or m['tag']:
            while i and i > start - 40 and (t[i - 1].isalnum() or t[i - 1] in '_.-'):                  # the start of the name
                i -= 1
            before = t[i - 1:i]
            if m['tag'] and before != '<':
                hide = False
            else:                               # $token = Get-Token: without quotes that is a command. password = ask(): a call
                hide = before != '$' and not (before in (':', '{') and _VARIABLE.search(t, max(i - 25, 0), i)) and not (
                    m['gap'] and _CALL.match(t, m.start('x')))
        elif m['shut']:
            hide = True
        else:                                   # 'password:' + $x + '...': that quote ends a text and starts none
            line = t.rfind('\n', max(start - 300, 0), start) + 1
            hide = not (line or start < 300) or not t.count("'" if kind == 'b' else '"', line, start) % 2
        if hide:
            found.append(m.span(kind))
        else:
            at = m.start(kind)
    return found


def hide_secrets(text):
    """The text as it may be shown and written down: with "(hidden)" in place of passwords and tokens. Only ever one word (or a short
    phrase in quotes) goes, so that nobody can hide code behind "password="."""
    t = text.replace('\u0130', 'i').lower()                             # (the one letter that gets longer when it is made small)
    found = _key_values(t) + [m.span('x') for m in _SHAPES.finditer(text)]
    for rx in _SECRETS:
        found += [m.span(m.lastgroup) for m in rx.finditer(t)]
    for m in re.finditer('convertto-securestring', t):
        if value := _PIPED.search(t, max(m.start() - 320, 0), m.start()):
            found.append(value.span('x'))
    out, at = [], 0
    for a, b in sorted(found):
        if a >= at:
            out += [text[at:a], '(hidden)']
        at = max(at, b)
    return ''.join(out) + text[at:]


def _place(text, rules, end):
    """(start, end) of the harm that one of these rules finds in a text, the ends of a long one first, or None."""
    parts = range(0, max(len(text) - LAP, 1), WINDOW - LAP)
    for part in dict.fromkeys(x for pair in zip(parts, reversed(parts)) for x in pair):
        t, seen = text[part:part + WINDOW].lower(), {}
        for rx in rules:
            if time.monotonic() > end:
                return None
            if E.rule_hit(rx, t, seen):
                def border(low, high, there):                           # (halving: where it begins to be there)
                    while high - low > 20 and time.monotonic() < end + 0.1:
                        mid = (low + high) // 2
                        low, high = (low, mid) if there(mid) else (mid, high)
                    return high
                stop = border(0, len(t), lambda i: E.rule_hit(rx, t[:i]))
                start = stop - border(0, stop, lambda i: E.rule_hit(rx, t[stop - i:stop]))
                return part + start, part + stop
    return None


def excerpt(text, most=1500, why=()):
    """What the user is shown of a text: its beginning, or, when the harm is only further in, the part around it. why: the reasons that
    rate() gave for the text, as they are or as (points, reason); with them it is found in a long text, too. Takes half a second at most
    (many short searches: no other thread has to wait that long)."""
    why = [x if isinstance(x, str) else x[1] for x in why]

    def points(part):
        r = E.new_result('process')
        _analyze(r, part)
        add_signs(r, part)
        told = _told(r)
        return sum(p for p, t in told[1] if not why or t in why[:1]) if told else 0
    if len(text) <= most or points(text[:most]):
        return text[:most]
    end = time.monotonic() + 0.4
    rules = [x for x in (*RULES, *E.SCRIPT_RULES, *E.COMMAND_RULES) if (x[1] in why if why else x[0] >= 20)]
    place = _place(text, [x[2] for x in sorted(rules, key=lambda x: (why.index(x[1]) if why else 0, -x[0]))], end)
    if not place:                               # only there once the disguise is undone
        size = 10 * most
        for i in range(0, len(text), size - most):
            if time.monotonic() > end:
                return text[:most]
            if points(text[i:i + size]):
                best = max((points(text[j:j + most // 2]) if time.monotonic() < end + 0.1 else 0, -j) for j in range(i, i + size, most // 4))
                place = -best[1], most // 2 - best[1]
                break
        else:
            return text[:most]
    start, stop = place
    line = text.find('\n', stop, stop + 60)                               # (to the end of that line, or a little more)
    stop = line if line >= 0 else min(stop + 60, len(text))
    front = max(start - most // 6, 0)                                   # some of what stands before it, from the start of a line
    at = text.find('\n', front, start) + 1 or text.find(' ', front, start) + 1 or front
    if stop - at <= most - 3:
        return '...' * (at > 0) + text[at:at + most - 3]
    half = most // 2 - 5                                                # far apart: how it begins and how it ends
    return '...' * (at > 0) + text[at:at + half] + '\n...\n' + text[stop - half:stop]


def shown(text, why=(), most=1500):
    """excerpt() with passwords and tokens hidden: before the text is cut, or a cut could part "password=" from what comes after it."""
    return excerpt(hide_secrets(text), most, why) if len(text) <= 5 * WINDOW else hide_secrets(excerpt(text, most, why))


_PHRASES = (('ClickFix trick: ', ''), ('the disguise hides', 'is disguised, and the disguise hides'), ('heavily disguised code', 'is heavily disguised'),
            ('HTML application', 'is an HTML application'), ('Windows script file', 'is a Windows script file'), ('encoded script', 'is an encoded script'),
            ('registry file that', 'is a registry file that'), ('settings shortcut that', 'is a settings shortcut that'),
            ('potentially unwanted', 'is potentially unwanted'), ('double extension', 'has a double extension'), ('long run of spaces', 'has a long run of spaces'),
            ('name hides', 'has a name that hides'), ('not all of', 'could not be checked in full: not all of'), ('only the first', 'could not be checked in full: only the first'))


def phrase(reason):
    """A reason in words that fit behind "code that ..." and "a command that ..."."""
    for start, words in _PHRASES:
        if reason.startswith(start):
            return words + reason[len(start):]
    return reason if re.match(r'[a-z]+s\b', reason) else 'shows this sign: ' + reason
