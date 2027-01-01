# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Back doors on a web server: pages (PHP, ASP, ASP.NET, JSP, Perl, Ruby, and servers written in Python or JavaScript) that run what a visitor sends.

Nothing is run; the text is read. Honest pages with a hole in them hand a visitor's words to a program as well ("convert " + name), so a command only
counts when it begins with what the visitor sent: then the visitor picks the program. What was sent is followed through variables."""
import base64
import binascii
import re
import time

from srcfetch import PAGE

SAVES = 'web page that saves any file a visitor sends, under a name of their choice'
NAMES = 'web page that runs any file a visitor names'
AS_CODE = 'has a web server run pictures or other harmless looking files as program code'
MOST = 2 * 2 ** 20
SETS, SECONDS = 4000, 2
PHP = {'php', 'phtml', 'pht', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'inc', 'module'}
ASP = {'asp', 'aspx', 'ashx', 'asmx', 'ascx', 'asax', 'cshtml', 'cer', 'asa'}
JSP = {'jsp', 'jspx', 'jspf', 'jhtml'}
PERL, RUBY = {'pl', 'cgi', 'pm'}, {'rb', 'erb', 'ru'}
PICTURES = {'jpg', 'jpeg', 'png', 'gif', 'ico', 'bmp', 'webp', 'svg', 'txt', 'css', 'log'}
_p = lambda t, flags=re.I: re.compile(t.replace('~~', ''), flags)

_KIND = {**dict.fromkeys(PHP, 'php'), **dict.fromkeys(ASP, 'asp'), **dict.fromkeys(JSP, 'jsp'), **dict.fromkeys(PERL, 'pl'), **dict.fromkeys(RUBY, 'rb'), 'py': 'py', 'pyw': 'py',
         'js': 'js', 'mjs': 'js', 'cjs': 'js', 'ts': 'js', 'mts': 'js', 'cts': 'js'}
EXTS = frozenset(_KIND)
# What a visitor sent
_SENT = {
    'php': r'\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_SERVER\s?\[\s?["\'](?:HTTP_\w{1,60}|QUERY_STRING|PATH_INFO|REQUEST_URI)["\']|\$HTTP_(?:GET|POST)_VARS|\$HTTP_RAW_POST_DATA|\bfile_get_contents\(\s?["\']php://input["\']|\bgetallheaders\('
           r'|\bfilter_input\(\s?INPUT_(?:GET|POST|COOKIE)\s?,\s?["\'][^"\'\n]{1,60}["\']\s?\)',      # (with a filter behind it, it is checked)
    'asp': r'(?<![\w.])(?:\w{1,30}\.)?Request(?:\.(?:Item|Form|QueryString|Headers|Params|Cookies|ServerVariables))?\s?[\[(]|\bRequest\.BinaryRead\s?\(',
    'jsp': r'\brequest\.get(?:Parameter|Header|InputStream|Reader|QueryString)\s?\(|\$\{\s?param\.',
    'pl': r'(?:\$\w{1,40}\s?->\s?|\b)param\s?\(|\$ENV\{\s?["\']?(?:QUERY_STRING|HTTP_\w{1,40})',
    'rb': r'(?<![\w.])params\s?\[|\brequest\.(?:env|body|params|query_string)\b',
    # (GET and POST in capitals: request.get('code') asks a table of a program's own, such as a message from another program on this PC)
    'py': r'\brequest\.(?:args|form|values|data|json|headers|cookies|(?-i:GET|POST)|body|get_json|get_data)\b|\bself\.get_argument\s?\(',
    'js': r'\breq(?:uest)?\.(?:query|body|params|headers|cookies)\b|\bctx\.(?:query|request\.body)\b'}
# Functions through which the words stay the visitor's
_WRAP = (r'(?:(?:@|\(string\)|(?:trim|base64_dec~~ode|urldecode|rawurldecode|stripslashes|hex2bin|gzinflate|gzuncompress|str_rot13|strrev|strval|chop|unescape|String|cstr|await|'
         r'(?:System\.)?(?:Text\.)?Encoding\.\w{2,10}\.GetString|(?:System\.)?Convert\.FromBase64~~String|(?:\w{1,20}\.){0,4}(?:b64decode|decode~~Buffer|decode|getDecoder\(\)\.decode))\s?\()\s{0,3}){0,5}')
_SHELL = r'(?:["\'](?:/c\s{1,3}["\']\s{0,3}[.+&]\s{0,3}|[^"\'\n]{0,80}?\b(?:cmd|(?:ba|da|z)?sh|power~~shell)(?:\.exe)?["\']?\s{1,3}[/-]c\s{0,3}["\']\s{0,3}[.+&]\s{0,3}))?'
_QUOTE = r'(?:["\'`]\s{0,3}(?=[{$#]))?(?:[$#]?\{|\$\{\\\s?)?\s{0,3}'
# ... what runs code, what runs commands: the text before the first word that is handed over
_CODE = {
    'php': r'(?<![\w>:$])(?:ev~~al|assert)\s?\(\s{0,3}|\bcreate_func~~tion\s?\([^,;\n]{0,80},\s{0,3}|\bpreg_replace\s?\(\s{0,3}["\'][^"\'\n]{1,80}/[a-z]{0,5}e[a-z]{0,5}["\']\s{0,3},\s{0,3}',
    'asp': r'(?<![\w.])(?:ev~~al|ex~~ecute|executeglobal)\s?\(?\s{0,3}|\bAssem~~bly\.Load\s?\(\s{0,3}',
    'jsp': r'\bdefine~~Class\s?\((?:\s{0,3}(?:null|"\w{0,40}")\s{0,3},)?\s{0,3}|\)\s{0,3}\.g\s?\(\s{0,3}|\b\w{0,30}engine\w{0,10}\.ev~~al\s?\(\s{0,3}',
    'pl': r'(?<![\w>$])ev~~al\s?\(?\s{0,3}',
    'rb': r'(?<![\w.])(?:ev~~al|instance_ev~~al)[\s(]\s{0,3}',
    'py': r'(?<![\w.])(?:ex~~ec)\s?\(\s{0,3}',
    'js': r'(?!x)x'}
_RUNS = {
    'php': r'(?<![\w>:$])(?:sys~~tem|ex~~ec|shell_ex~~ec|passt~~hru|popen|proc_open|pcntl_ex~~ec)\s?\(\s{0,3}|`',
    'asp': r'\.Arguments\s{0,3}=\s{0,3}|\.(?:Ex~~ec|Run)\s?\(\s{0,3}|\bProcessStart~~Info\s?\((?:[^,;\n]{1,120},)?\s{0,3}|\bProcess\.Sta~~rt\s?\((?:[^,;\n]{1,120},)?\s{0,3}',
    'jsp': r'\.ex~~ec\s?\(\s{0,3}(?:new\s{1,3}String\s{0,3}\[\s{0,3}\]\s{0,3}\{(?:\s{0,3}"[^"\n]{1,40}"\s{0,3},){0,3}\s{0,3})?|\bProcess~~Builder\s?\((?:\s{0,3}"[^"\n]{1,40}"\s{0,3},){0,3}\s{0,3}',
    'pl': r'(?<![\w>$])(?:sys~~tem|ex~~ec|readpipe)\s?\(?\s{0,3}|`|\bqx\s{0,3}[{(/|!]\s{0,3}',
    'rb': r'(?<![\w.])(?:sys~~tem|ex~~ec|spawn|IO\.popen|Open3\.\w{4,12})[\s(]\s{0,3}|`|%x[{(\[]\s{0,3}',
    'py': r'(?!x)x', 'js': r'(?!x)x'}
_VAR = {'php': r'\$\w{1,60}', 'pl': r'[$@]\w{1,60}', 'asp': r'[A-Za-z_]\w{0,60}', 'jsp': r'[A-Za-z_]\w{0,60}', 'rb': r'@?[a-z_]\w{0,60}', 'py': r'[A-Za-z_]\w{0,60}', 'js': r'[A-Za-z_$][\w$]{0,60}'}
_FIRST = {k: _p(r'(?P<run>' + _CODE[k] + r')' + _WRAP + _QUOTE + r'(?:(?P<sent>' + _SENT[k] + r')|(?P<var>' + _VAR[k] + r')(?![\w$(]|\s?(?:\.\w|->|::)))') for k in _CODE}
_FIRST_CMD = {k: _p(r'(?P<run>' + _RUNS[k] + r')' + _WRAP + _SHELL + _WRAP + _QUOTE + r'(?:(?P<sent>' + _SENT[k] + r')|(?P<var>' + _VAR[k] + r')(?![\w$(]|\s?(?:->|::)))') for k in _RUNS}
_TAKES = {k: _p(r'^' + _WRAP + _QUOTE + r'(?:(?P<sent>' + _SENT[k] + r')|(?P<var>' + _VAR[k] + r')(?![\w$(]))') for k in _SENT}
_SET = {k: re.compile(r'(?:^|[;{}(\s,&])(?:(?:my|our|var|let|const|dim|set|string|String|byte\s?\[\s?\]|InputStream|BufferedReader)\s{1,3})?(' + _VAR[k] + r')\s{0,3}=(?![=>~])\s{0,3}(?=([^;\n]{1,400}))', re.M) for k in _SENT}
_KNOWN = _p(r'^(?:ev~~al|assert|sys~~tem|ex~~ec|shell_ex~~ec|passt~~hru|popen|create_func~~tion)$')
# Taken apart into pieces: 'ass'.'ert'
_JOIN = re.compile(r'(["\'])((?:(?!\1)[^\\\n]){0,200})\1(?:\s{0,3}\.\s{0,3}(["\'])((?:(?!\3)[^\\\n]){0,200})\3)+')
_PIECE = re.compile(r'(["\'])((?:(?!\1)[^\\\n]){0,400})\1')
_CALLS_BACK = _p(r'\b(?:call_user_func(?:_array)?|array_map|array_walk|array_filter|usort|uasort|uksort|register_shutdown_func~~tion|array_reduce|iterator_apply)\s?\(([^;\n]{1,400})')
_REMARK = re.compile(r'(?<=[\s;{}])(?://|#(?!\{))|/\*')
_GUARDED = re.compile(r'\b(?:in_array|escapeshell(?:arg|cmd)|intval|is_numeric|ctype_\w+|array_key_exists|method_exists|basename|md5|sha1|hash|shlex\.quote|quotemeta|whitelist|allowed\w*)\b|\(int\)', re.I)
_ASKED_FIRST = re.compile(r'\b(?:in_array|array_key_exists)\s?\(\s?(\$\w{1,60})(?=\s?,)')
_OR_ENDS = re.compile(r'\s?,[^;{\n]{1,200}\)\s?\)?\s?\{?[^;\n]{0,120}\b(?:die|exit|return|wp_die|http_response_code|throw)\b')
_ENDS = re.compile(r'\b(?:die|exit|return|wp_die|http_response_code|throw)\b')
_ANY = {k: _p(v) for k, v in _SENT.items()}
# Input that gets its names without a line that says "$c = $_GET[...]": a loop over all of it, and functions that make a variable of every field
_ALL_OF = r'(?:(?:@|\(array\)|(?:array_(?:keys|values|merge|filter|reverse|slice|unique|map))\s?\()\s{0,9}(?:["\'][^"\'\n]{1,60}["\']\s?,\s{0,3})?){0,4}'
_EACH = _p(r'\bforeach\s?\(\s{0,9}(?P<all>' + _ALL_OF + r'(?:(?P<sent>' + _SENT['php'] + r')|(?P<var>\$\w{1,60})(?![\w(]|->|::))?[^;{}]{0,300}?)\s{1,9}as\s{1,9}(?:(?P<key>\$\w{1,60})\s{0,9}=>\s{0,9})?&?\s?(?P<one>\$\w{1,60})\s{0,9}\)')
_UNPACKS = _p(r'\b(?P<how>extract|parse_str|mb_parse_str)\s?\(\s{0,9}' + _ALL_OF + r'(?:(?P<sent>' + _SENT['php'] + r')|(?P<var>\$\w{1,60})(?![\w(]|->|::))(?P<rest>[^;{}]{0,200})')
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*+"?|\'(?:[^\'\\]|\\.)*+\'?|\?>(?:(?!<\?)[\s\S])*+|[{}]')
_MAKES = re.compile(r'\bfunction\b\s{0,3}&?\s?\w{0,60}\s{0,3}\([^{};]{0,2000}?\)[^{};]{0,300}?(?=\{)', re.I)
_OUT_OF = re.compile(r'\b(?:preg_match(?:_all)?|exec|system|passthru|parse_str|sscanf|openssl_\w{2,40}|getopt)\s?\([^;]{0,400}?,\s{0,3}(\$\w{1,60})\s{0,3}[,)]', re.I)
_BROUGHT = re.compile(r'\b(?:include|require)(?:_once)?\b|\bglobal\s', re.I)
_OF_PHP = {'$this', '$GLOBALS', '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SERVER', '$_FILES', '$_ENV', '$_SESSION', '$argv', '$argc'}


def _without_remarks(text):
    """The text without its remarks. A sign for one that stands between quotes is none: else code could hide behind '/*'."""
    out, at = [], 0
    while m := _REMARK.search(text, at):
        line = text.rfind('\n', max(0, m.start() - 3000), m.start()) + 1 or max(0, m.start() - 3000)
        before = text[max(line, at):m.start()]
        if before.count('"') % 2 or before.count("'") % 2:
            out.append(text[at:m.end()])
            at = m.end()
            continue
        out.append(text[at:m.start()] + ' ')
        end = text.find('*/', m.end()) if m[0] == '/*' else text.find('\n', m.end())
        if end < 0:
            if m[0] == '/*':                                     # never closed: no remark
                out.append(text[m.start():])
            return ''.join(out)
        at = end + 2 if m[0] == '/*' else end
    return ''.join(out) + text[at:]


def _folded(x):
    """The word that a piece of PHP puts together: 'ass'.'ert', strrev('tressa'), base64 of a name. '' when it cannot be told."""
    x = x.strip()
    m = re.match(r'(strrev|str_rot13|base64_' r'decode|hex2bin)?\s?\(?\s{0,3}((?:["\'][^"\'\n]{0,200}["\']\s{0,3}\.?\s{0,3}){1,20})\)?$', x)
    if not m:
        return ''
    word = ''.join(y[1] for y in _PIECE.findall(m[2]))
    try:
        if m[1] == 'strrev':
            return word[::-1]
        if m[1] == 'str_rot13':
            import codecs
            return codecs.decode(word, 'rot13')
        if m[1] == 'hex2bin':
            return bytes.fromhex(word).decode('latin1')
        if m[1]:
            return base64.b64decode(word + '=' * (-len(word) % 4)).decode('latin1')
    except (ValueError, binascii.Error):
        return ''
    return word


def _closes(text, at):
    """Where the block ends in which the place at stands. Brackets in quotes and outside the code are none."""
    deep = 0
    for m in _QUOTED.finditer(text, at):
        deep += (m[0] == '{') - (m[0] == '}')
        if deep < 0:
            return m.start()
    return len(text)


def _body(text, at):
    """Where the body of a loop ends whose head ends at this place."""
    at += len(text[at:at + 2000]) - len(text[at:at + 2000].lstrip())
    if text[at:at + 1] == '{':
        return _closes(text, at + 1) + 1
    end = text.lower().find('endforeach', at) if text[at:at + 1] == ':' else text.find(';', at)
    return end + 1 if end >= 0 else len(text)


def _without(text, spans):
    out, at = [], 0
    for a, z in sorted(spans):
        if a >= at:
            out += [text[at:a], ';']
            at = z
    return ''.join(out) + text[at:]


def _unsaid(text, theirs):
    """(points, code, names), one by one: the rest of a block in which these names hold what a visitor sent, without functions (they have names of their own)."""
    until = time.monotonic() + SECONDS                              # (what is done with each of them counts as well)
    found = [m for rx in (_UNPACKS, _EACH) for m in rx.finditer(text) if m['sent'] or m['var'] in theirs]
    for k, m in enumerate(found):
        if k > 300 or time.monotonic() > until:                     # (so many: all the others at once)
            last = found[k:]
            yield 60, text[min(x.start() for x in last):], {y for x in last if x.re is _EACH for y in (x['one'], x['key']) if y}
            return
        rest = text[m.end():_closes(text, m.end())]
        rest = _without(rest, [(x.end(), _closes(rest, x.end() + 1) + 1) for x in _MAKES.finditer(rest)])
        if m.re is _EACH and not (m['key'] and re.search(r'\$\{?' + re.escape(m['key']) + r'\b\}?\s{0,3}=(?!=)', rest)):      # ($$name = $value: does what extract() does)
            if _GUARDED.search(re.sub(r'array_\w+', '', m['all'])):
                continue
            names, pts = {m['one'], m['key']} - {None}, 60
            # (in the body of another loop that gives the name something of the page's own, it is that)
            rest = _without(rest, [(x.end(), _body(rest, x.end())) for x in _EACH.finditer(rest) if not (x['sent'] or x['var'] in theirs or x['var'] in names) and names & {x['one'], x['key']}])
        elif m.re is _UNPACKS and m['how'].lower() != 'extract' and (x := re.search(r',\s{0,3}(\$\w{1,60})\s{0,3}\)', m['rest'])):
            names, pts = {x[1]}, 60
        else:                                                       # every name that the page does not fill itself afterwards
            filled = lambda part: {x[1] for x in _SET['php'].finditer(part) if x[1] not in re.findall(r'\$\w+', x[2])} | {x[1] for x in _OUT_OF.finditer(part)}
            own = filled(rest) | {y for x in _EACH.finditer(rest) if not x['sent'] for y in (x['one'], x['key'])}
            own |= filled(text[:m.start()]) if m.re is _UNPACKS and 'EXTR_SKIP' in m['rest'] else set()
            names, pts = set(re.findall(r'\$\w{1,60}', rest)) - own - _OF_PHP, 40 if _BROUGHT.search(text) else 60
        yield pts, rest, names


def _theirs(kind, text, known=()):
    """The variables that begin with what a visitor sent, and (PHP) those that hold the name of a function that runs things."""
    out, names = set(known), set()
    sets = [(m[1], m[2]) for _, m in zip(range(SETS), _SET[kind].finditer(text))]
    for _ in range(3):
        before = len(out)
        for var, value in sets:
            m = _TAKES[kind].match(value)
            # (also a value that is only looked up first: isset($_GET['c']) ? $_GET['c'] : '')
            m = m or kind == 'php' and re.match(r'\(?\s{0,3}!?\s{0,3}(?:isset|empty|array_key_exists)\b[^?\n]{1,200}\?(?!\?)\s{0,3}(?=\$)', value) and _TAKES[kind].match(value.split('?', 1)[1].strip())
            if m and not _GUARDED.search(value) and (m['sent'] or m['var'] in out):
                out.add(var)
        if len(out) == before:
            break
    if kind == 'php':
        asked = (m for m in _ASKED_FIRST.finditer(text) if m[1] in out)
        out -= {m[1] for _, m in zip(range(SETS), asked) if _ENDS.search(re.split(r'[;\n]', text[m.end():m.end() + 340], maxsplit=1)[0]) and _OR_ENDS.match(text, m.end())}
        names = {var for var, value in sets if _KNOWN.match(_folded(value))}
    return out, names


def _php_calls(text, theirs, names):
    """$f($_POST['a']) where $f is a name that was put together, or where the visitor picks the function as well."""
    sent = _ANY['php']
    for m in re.finditer(r'(\$\w{1,60}(?:\s?\[[^\]\n]{1,60}\])?)\s?\(([^;\n]{1,300})', text):
        var = re.match(r'\$\w+', m[1])[0]
        given = _TAKES['php'].match(m[2].strip())
        known = given and (given['sent'] or given['var'] in theirs)
        if known and (var in names or var in theirs or sent.match(m[1])):
            return True
    for m in _CALLS_BACK.finditer(text):
        first, _, rest = m[1].partition(',')
        took = _TAKES['php'].match(first.strip())
        picks = took and (took['sent'] or took['var'] in theirs)
        if (picks or _KNOWN.match(_folded(first)) or first.strip() in names) and (sent.search(rest) or not theirs.isdisjoint(re.findall(r'\$\w{1,60}', rest))):
            return True
    return False


def _runs(kind, text, theirs):
    """Does code or a command begin with what a visitor sent?"""
    for rx in (_FIRST[kind], _FIRST_CMD[kind]):
        at = ticks = 0
        for m in rx.finditer(text):
            # An opening ` is one with an even number of them before it on its line
            if m['run'] == '`':
                if (line := text.rfind('\n', at, m.start())) >= 0:
                    at, ticks = line + 1, 0
                ticks += text.count('`', at, m.start())
                at = m.start()
                if ticks % 2:
                    continue
            if m['run'] == '`' and re.search(r'\b(?:from|into|update|table|join|describe|columns|index|by|where|and|set)\s{1,5}$', text[max(0, m.start() - 20):m.start()], re.I):
                continue
            if kind == 'asp' and '.run' in m['run'].lower() and not re.search(r'wscript|shell', text, re.I):
                continue
            if (m['sent'] or m['var'] in theirs) and not _GUARDED.search(text, m.start(), min(len(text), m.end() + 1)):
                return True
    return False


def signs(ext, text):
    """[(points, reason)]"""
    kind = _KIND.get(ext)
    if not kind or not (_ANY[kind].search(text[:MOST])):
        return []
    text = _without_remarks(text[:MOST]) if kind in ('php', 'jsp', 'js') else text[:MOST]
    theirs, names = _theirs(kind, text)
    out = []
    if _runs(kind, text, theirs):
        return [(45 if kind == 'py' else 60, PAGE)]                 # (in Python, a server for tests or notebooks runs code it is sent on purpose)
    if kind == 'asp' and re.search(r'\bCreateObject\(\s?"WSc' r'ript\.Shell"', text, re.I) and re.search(r'\.(?:ex' r'ec|run)\s?\(\s?"[^"\n]{0,60}cmd(?:\.exe)?\s{1,3}/c[^"\n]{0,20}"\s?&\s?request', text, re.I):
        return [(60, PAGE)]
    if kind == 'php':
        if _php_calls(text, theirs, names):
            return [(60, PAGE)]
        for pts, rest, known in _unsaid(text, theirs) if 'foreach' in text or 'extract' in text or 'parse_str' in text else ():
            known, called = _theirs(kind, rest, known)
            if _runs(kind, rest, known) or _php_calls(rest, known, called):
                return [(pts, PAGE)]
        for m in re.finditer(r'\b(?:file_put_contents|fwrite|fputs)\s?\(([^;\n]{1,400})', text):
            name, _, body = m[1].partition(',')
            a, b = _TAKES['php'].match(name.strip()), _TAKES['php'].match(body.strip())
            if a and b and (a['sent'] or a['var'] in theirs) and (b['sent'] or b['var'] in theirs):
                out.append((45, SAVES))
                break
        m = re.search(r'(?<![\w>:$])(?:include|require)(?:_once)?\s?\(?\s{0,3}@?(?:\$_(?:GET|POST|REQUEST|COOKIE)\s?\[[^\]\n]{1,60}\])\s{0,3}\)?\s{0,3};', text)
        if m:
            out.append((25, NAMES))
    return out


def server_settings(name, text):
    """.htaccess, .user.ini and php.ini that make a picture run as code."""
    base = name.replace('\\', '/').rpartition('/')[2].lower()
    if base in ('.htaccess', 'htaccess', 'httpd.conf', 'apache2.conf'):
        for m in re.finditer(r'^[ \t]{0,40}(?:addtype|addhandler)[ \t]{1,9}[\w./+-]{0,60}(?:x-httpd-php|php\d?-script|fcgid|cgi-script)[\w./+-]{0,20}((?:[ \t]{1,9}\.?\w{1,12}){1,20})', text, re.M | re.I):
            if {x.strip('.').lower() for x in m[1].split()} & (PICTURES - {'log'}):
                return [(45, AS_CODE)]
        if re.search(r'<files(?:match)?[ \t]{1,9}["\']?[^>\n]{0,80}\b(?:jpe?g|png|gif|ico)\b[^>\n]{0,40}>(?:(?!</files)[\s\S]){0,600}?sethandler[ \t]{1,9}["\']?application/x-httpd-php', text, re.I):
            return [(45, AS_CODE)]
    if base in ('.htaccess', '.user.ini', 'php.ini'):
        m = re.search(r'^[ \t]{0,40}(?:php_value[ \t]{1,9})?auto_(?:prepend|append)_file[ \t]{0,9}[= \t][ \t]{0,9}["\']?([^"\'\s;]{1,300})', text, re.M | re.I)
        if m and (m[1].rpartition('.')[2].lower() in PICTURES or re.match(r'(?:https?|data|php)://?|data:', m[1], re.I)):
            return [(45, AS_CODE)]
    return []


def hidden_page(data):
    """A PHP page inside a file that is something else (a picture with a page behind it, or in its description)."""
    at = data.find(b'<?ph' b'p')
    if at < 0:
        return []
    return signs('php', data[at:at + MOST].decode('latin1'))
