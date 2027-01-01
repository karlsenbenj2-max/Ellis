# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What macros of Office do that the general rules for scripts do not see: fetch a template with more macros, start code through odd calls of Windows, copy
or mail themselves, run a command that is kept in a cell or a form. And the other way round: macros that start by themselves but only do office work."""
import re

TEMPLATE = 'macro that has Office fetch a template, which can bring more macros, from the internet'
MEMORY = 'macro that puts code into memory and has Windows start it through a call meant for something else'
SPREADS = 'macro that copies itself into the template of every new document'
MAILS = 'macro that mails its own document to everybody in the address book'
ELSEWHERE = 'macro that runs a command which is kept elsewhere in the document'
OPENS = 'macro that opens a download on the internet by itself'
EXTS = {'bas', 'vba', 'cls', 'frm'}
MOST = 4 * 2 ** 20
_p = lambda t: re.compile(t.replace('~~', ''))
_AUTO = re.compile(r'\bsub\s{1,20}(?:auto_?(?:open|exec|close|new|exit)|(?:document|workbook|presentation)_?(?:open|close|new|beforeclose|activate))\b')
_TEMPLATE = re.compile(r'\.(?:attached' r'template\s{0,9}=|addins\.add\s{0,9}\(?)\s{0,9}"(https?://[^"\n]{4,1000})')
_DECLARED = re.compile(r'\bdeclare\s{1,9}(?:ptrsafe\s{1,9})?(?:function|sub)\s{1,9}(\w{1,80})\s{1,9}lib\s{1,9}"[^"\n]{1,80}"(?:\s{1,9}alias\s{1,9}"([^"\n]{1,80})")?')
_ROOM = _p(r'(?:nt)?(?:virtual~~alloc(?:ex)?|heap~~alloc|heap~~create|allocatevirtual~~memory|createfile~~mapping\w?|mapviewof~~file\w{0,3}|virtual~~protect)')
# These take the address of a function of the caller's own and call it. In Office nobody needs any of them
_CALLER = _p(r'(?:enum(?:system(?:locales|codepages|language~~groups|geoid|geonames)|date~~formats|time~~formats|calendar~~info|uilanguages|language~~grouplocales|resource~~types|'
             r'page~~files|dirtree|desktops|windowstations|props|pwrschemes)(?:ex){0,2}[aw]?|createtimer~~queuetimer|createfiber|create~~thread(?:poolwait|pooltimer)?|createremote~~thread(?:ex)?|'
             r'queueuser~~(?:apc|workitem)|ntqueueapc~~thread|ldrcallenclave|flsalloc|rtlusrfiberstart)')
_NORMAL = re.compile(r'\bnormal' r'template\b|\bnormal\.dot|\bstartuppath\b|\\xl' r'start\b')
_READS = re.compile(r'\.code' r'module\b[^\n]{0,60}?\.lines\b|\.lines\s{0,3}\(\s{0,3}1\s{0,3},|\.export\b|\borganizer' r'copy\b')
_WRITES = re.compile(r'\.addfrom' r'string\b|\.insert' r'lines\b|\.addfrom' r'file\b|\.import\b|\borganizer' r'copy\b')
_BOOK = re.compile(r'\baddress(?:entries|lists)\b')
_ITSELF = re.compile(r'\battach' r'ments\.add\b[^\n]{0,40}?\b(?:this|active)(?:document|workbook|presentation)\.(?:fullname|path)|\battach' r'ments\.add\b[^\n]{0,30}?\bapplication\.vbe')
_KEPT = _p(r'(?:\bsh~~ell(?:\s|\()|\.(?:run|ex~~ec|shellex~~ecute)[\s(]|\bcreate\s{1,3})\s{0,9}\(?\s{0,9}(?:cstr\(|trim\(|strreverse\(){0,2}\s{0,3}(?:(?:\w{1,60}\.){0,4}(?:range|cells)\s{0,3}\(|'
           r'(?:\w{1,60}\.){0,4}(?:variables|builtindocument~~properties|customdocument~~properties)\s{0,3}\(|'
           r'\w{1,60}\.(?:\w{1,60}\.)?(?:text|caption|controltip~~text|tag|alternative~~text|value)\b|(?:\w{1,60}\.){0,3}shapes\s{0,3}\()')
_FOLLOWS = re.compile(r'\.follow' r'hyperlink\s{0,9}\(?(?:address:=)?\s{0,9}"(https?://[^"\n]{4,1000}?\.(?:zip|rar|7z|iso|img|exe|msi|js|vbs|hta|lnk|bat|cmd|cab)(?:[?#][^"\n]{0,300})?)"')
_CLASS = re.compile(r'\bcreateobject\b\s{0,9}(?:\(\s{0,9}(?:"([^"\n]{0,100})"\s{0,9}[,)])?)?')
_OFFICE_WORK = re.compile(r'scripting\.(?:dictionary|filesystemobject)|(?:outlook|excel|word|powerpoint|access|visio|msproject|publisher)\.application(?:\.\d{1,2})?|adodb\.(?:connection|recordset|command)(?:\.\d\.\d)?|'
                          r'adox\.catalog|dao\.dbengine(?:\.\d{2,3})?|vbscript\.regexp|(?:msxml2|microsoft)\.(?:domdocument|xmldom)(?:\.\d\.\d)?|system\.collections\.(?:arraylist|sortedlist)|wscript\.network')
# ... and nothing of this beside it
_MORE = _p(r'\bdeclare\s|\bgetobject\b|\bsh~~ell\b|\.(?:run|ex~~ec|shellex~~ecute)\b|\bex~~ecute\b|followhyper~~link|callby~~name|strreverse|\bvbproject\b|attached~~template|\bstartup\b|application\.ontime|\bevaluate\b|'
           r'https?:|\\\\[\w.]{3,60}\\|\.(?:exe|bat|cmd|com|scr|dll|vbs|vbe|jse?|wsf|wsh|hta|ps1|lnk|msi|cpl|reg|jar|dotm|xlam?)\b|\bchrw?\$?\(\s{0,3}\d{1,3}\s{0,3}\)\s{0,3}&\s{0,3}chrw?|&h[0-9a-f]{2},')


_NO_CODE = re.compile(r"(?mi)^[ \t\r]*+(?:(?:'|rem\b)[^\n]*+)?(?:\n|\Z)")


def core(code):
    """(the text of macros that is worth a look, is that all of it?). Of a very long one without empty lines and remarks; if that is still too much, both its
    ends. (A remark that goes on in the next line leaves that line here: too much is read then, not too little.)"""
    if len(code) <= MOST:
        return code, True
    code = _NO_CODE.sub('', code.replace('\r\n', '\n').replace('\r', '\n'))
    return (code, True) if len(code) <= MOST else (code[:MOST // 2] + '\n' + code[-MOST // 2:], False)


def signs(code):
    """[(points, reason)] for the text of macros, in small letters."""
    import engine as E
    code, out = core(code)[0], []
    auto = bool(_AUTO.search(code))
    if any(E.far_address(m[1]) for m in _TEMPLATE.finditer(code)):
        out.append((45, TEMPLATE))
    called = {(m[2] or m[1]).lower() for m in _DECLARED.finditer(code)}
    if any(_ROOM.fullmatch(x) for x in called) and any(_CALLER.fullmatch(x) for x in called):
        out.append((45, MEMORY))
    if _NORMAL.search(code) and _READS.search(code) and _WRITES.search(code):
        out.append((45, SPREADS))
    if _BOOK.search(code) and _ITSELF.search(code) and re.search(r'\.send\b', code):
        out.append((45, MAILS))
    if auto and _KEPT.search(code):
        out.append((20, ELSEWHERE))
    if auto and any(E.far_address(m[1]) for m in _FOLLOWS.finditer(code)):
        out.append((25, OPENS))
    return out


def office_work(code):
    """Does a macro that makes objects only use those for lists, text, other programs of Office and databases?"""
    made = [m[1] for m in _CLASS.finditer(code)]
    return bool(re.search(r'\b(?:sub|function|property)\b', code)) and all(x and _OFFICE_WORK.fullmatch(x.strip()) for x in made) and not _MORE.search(code)
