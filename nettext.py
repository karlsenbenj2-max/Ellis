# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the text functions of .NET give back, worked out on paper for netcode.py.

A program that wants to hide a command puts it together when it runs: backwards, letter by letter, out of numbers, out of a
packed text. The functions it needs for that only turn one text into another, so their results can be worked out here. Nothing of the
program is run, and nothing is done but work on text and numbers, each with a limit for its size.

A letter is a number, as in .NET itself, until it is known to be text; UNKNOWN stands for everything that is not known."""
import base64
import html
import re
import urllib.parse
import zlib

UNKNOWN = '%unknown'
MOST_TEXT = 4000                        # letters of one text
MOST_ITEMS = 16_000                     # items of one array
NOT_HERE = object()                     # (a function that is not in this file)


class Row:
    """An array, or a list."""
    def __init__(self, has=(), kind='', size=0):
        self.has, self.kind, self.size = list(has), kind, size          # kind: 'char', 'byte', another number, or '' for anything else


class Build:
    """A StringBuilder."""
    def __init__(self, text=''):
        self.text = text


class Stream:
    """A MemoryStream, or what reads one."""
    def __init__(self, data=''):
        self.data = data


class Place:
    """A field of the program that is named itself, not its value (ldtoken)."""
    def __init__(self, token):
        self.token = token


def cost(args):
    """How many steps a function with these arguments counts for, besides its own."""
    return sum(len(x.has) // 16 if isinstance(x, Row) else len(x) // 256 if isinstance(x, str) else len(x.text) // 256 if isinstance(x, Build) else 0 for x in args)


def say(v):
    if isinstance(v, str):
        return str(v)
    if isinstance(v, bool):
        return str(int(v))
    if isinstance(v, int):
        return str(v)
    if isinstance(v, Build):
        return v.text
    if isinstance(v, Row):
        if v.kind in ('char', 'byte'):
            x = data(v) if v.kind == 'byte' else text(v)
            return x[:MOST_TEXT] if x and x.strip('\0') else UNKNOWN
        return ' '.join(UNKNOWN if isinstance(x, Row) else say(x) for x in v.has[:40])
    return UNKNOWN


def text(v):
    """The text that a value stands for, or None."""
    if isinstance(v, str):
        return None if v == UNKNOWN else str(v)
    if isinstance(v, Build):
        return v.text
    if isinstance(v, Row):
        out = [chr(x) if isinstance(x, int) and 0 <= x < 0x110000 else x if isinstance(x, str) and x != UNKNOWN else None for x in v.has]
        return None if None in out else ''.join(out)
    return None


def data(v):
    """The bytes that a value stands for, one letter for each, or None."""
    if isinstance(v, Row):
        return ''.join(chr(x & 255) for x in v.has) if all(isinstance(x, int) for x in v.has) else None
    if isinstance(v, Stream):
        return v.data or None
    return str(v) if isinstance(v, str) and v != UNKNOWN else None


def upto(parts):
    """These texts one behind the other, as many as there is room for."""
    out, room = [], MOST_TEXT
    for x in parts:
        out.append(x[:room])
        room -= len(x)
        if room <= 0:
            break
    return ''.join(out)


def rows(b):
    return Row((ord(x) & 255 for x in b[:MOST_ITEMS]), 'byte')


def pieces(args):
    """The items of what a function is given, those of arrays one by one."""
    for x in args:
        if isinstance(x, Row) and x.kind != 'char':
            yield from x.has
        else:
            yield x


def _number(x, base=10):
    try:
        return int(x, base) if len(x) < 40 else UNKNOWN
    except ValueError:
        return UNKNOWN


def _plain(p):
    """A pattern that stands for one text only, or None. (Any other is left alone: it could take for ever.)"""
    x = re.sub(r'\\([^\w\s])', r'\1', p)
    return x if x and not re.search(r'[\\^$.|?*+()\[\]{}]', re.sub(r'\\[^\w\s]', '', p)) else None


def _part(a, start=0, count=None):
    """A part of a text; the arguments of the method follow it."""
    x = text(a)
    if x is None or not isinstance(start, int) or not (count is None or isinstance(count, int)) or start < 0 or (count or 0) < 0:
        return UNKNOWN
    return x[start:] if count is None else x[start:start + count]


def _split(a, by=None, *_):
    x = text(a)
    marks = by.has if isinstance(by, Row) else [by]
    marks = [chr(m) if isinstance(m, int) and 0 <= m < 0x110000 else m for m in marks]
    if x is None or not marks or not all(isinstance(m, str) and m and m != UNKNOWN for m in marks):
        return UNKNOWN
    return Row(re.split('|'.join(map(re.escape, marks[:50])), x, maxsplit=MOST_ITEMS))


def _turned(a, start=None, count=None):
    if isinstance(a, Row):
        return Row(a.has[::-1], a.kind)
    x = text(a)
    return UNKNOWN if x is None else x[::-1]


def _turn(a, start=0, count=None):
    if isinstance(a, Row) and isinstance(start, int) and start >= 0:
        end = len(a.has) if not isinstance(count, int) else start + count
        a.has[start:end] = a.has[start:end][::-1]
    return UNKNOWN


def _new_text(a, start=None, count=None):
    if isinstance(a, int):                                              # new string('x', 5)
        return chr(a) * min(start, MOST_TEXT) if isinstance(start, int) and start >= 0 and 0 <= a < 0x110000 else UNKNOWN
    return _part(a, start or 0, count)


def _letter(a, *_):
    return chr(a) if isinstance(a, int) and 0 <= a < 0x110000 else a if isinstance(a, str) else UNKNOWN


def _code(a, at=0, *_):
    x = text(a)
    return ord(x[at]) if x and isinstance(at, int) and 0 <= at < len(x) else UNKNOWN


def _replace(a, old=None, new=None, *_):
    x, old, new = text(a), _letter(old), _letter(new)
    return UNKNOWN if x is None or old in ('', UNKNOWN) or new == UNKNOWN or x.count(old) * len(new) > 100_000 else x.replace(old, new)[:MOST_TEXT]


def _of_strings(f):
    """A function of texts: UNKNOWN when one is not known."""
    def call(a, *rest):
        x = text(a)
        return UNKNOWN if x is None else f(x, *rest)
    return call


def _pattern(x, p, new=None, *_):
    p = _plain(p) if isinstance(p, str) and p != UNKNOWN else None
    return UNKNOWN if p is None else Row(x.split(p)) if new is None else _replace(x, p, new)


def _to_number(a, base=10, *_):
    return a if isinstance(a, int) else UNKNOWN if text(a) is None else _number(text(a), 16 if base in (16, 515, 512) else base if base in (2, 8) else 10)


def _from_hex(x):
    try:
        return rows(bytes.fromhex(x).decode('latin1'))
    except ValueError:
        return UNKNOWN


def from_base64(x):
    try:
        return rows(base64.b64decode(x, validate=True).decode('latin1'))
    except ValueError:
        return UNKNOWN


def _unpacked(a, mode=0, *_):
    x = data(a)
    if x and not mode:
        for bits in (31, -15, 15):
            try:
                return Stream(zlib.decompressobj(bits).decompress(x.encode('latin1'), MOST_ITEMS).decode('latin1'))
            except (zlib.error, UnicodeEncodeError):
                pass
    return Stream()


def decoded(x, how=''):
    """Bytes as text."""
    if how.startswith(('unicode', 'utf-16')) or x.count('\0') * 3 > len(x):
        return x.replace('\0', '')
    try:
        return x.encode('latin1').decode('utf-8')
    except (UnicodeEncodeError, UnicodeDecodeError):
        return x


def _get_string(how, a=None, start=0, count=None):
    x = data(a)
    if x is None or not isinstance(start, int) or not (count is None or isinstance(count, int)):
        return UNKNOWN
    return decoded(x[start:] if count is None else x[start:start + count], how if isinstance(how, str) else '')


def _get_bytes(how, a=None, *_):
    x = text(a)
    if x is None:
        return UNKNOWN
    return rows((x.encode('utf-16-le', 'replace') if how == 'unicode' else x.encode('utf-8', 'replace')).decode('latin1'))


def _pour(a, b=None, *_):
    if isinstance(a, Stream) and isinstance(b, Stream):
        b.data = (b.data + a.data)[:MOST_ITEMS]
    return UNKNOWN


def _write(a, x=None, start=0, count=None):
    x = data(x)
    if isinstance(a, Stream) and x and isinstance(start, int) and isinstance(count, (int, type(None))):
        a.data = (a.data + (x[start:] if count is None else x[start:start + count]))[:MOST_ITEMS]
    return UNKNOWN


def _add(a, x=None, *_):
    if isinstance(a, Row) and len(a.has) < MOST_ITEMS:
        a.has.append(x)
    return UNKNOWN


def _item(a, i=None, *_):
    if isinstance(a, Row) and isinstance(i, int) and 0 <= i < len(a.has):
        return a.has[i]
    return _code(a, i) if isinstance(a, str) and isinstance(i, int) else UNKNOWN


def _length(a, *_):
    if isinstance(a, Row):
        return len(a.has)
    x = text(a)
    return UNKNOWN if x is None else len(x)


# ---------------------------------------------------------------------------------------------------- StringBuilder
def _append(b, x=UNKNOWN, start=None, count=None):
    if isinstance(b, Build):
        if isinstance(start, int):                                      # Append('x', 5) and Append(text, start, count)
            x = _new_text(x, start, count) if isinstance(x, int) else _part(x, start, count)
        b.text = (b.text + say(x))[:MOST_TEXT]
        return b
    return UNKNOWN


def _built(change):
    def call(b, *rest):
        if not isinstance(b, Build):
            return UNKNOWN
        x = change(b.text, *rest)
        b.text = x[:MOST_TEXT] if isinstance(x, str) else UNKNOWN
        return b
    return call


def _insert(x, at=None, new=None, *_):
    new = _letter(new) if not isinstance(new, Row) else text(new)
    return x[:at] + new + x[at:] if isinstance(at, int) and at >= 0 and isinstance(new, str) else UNKNOWN


def _remove(x, at=None, count=None):
    if not isinstance(at, int) or at < 0 or not (count is None or isinstance(count, int) and count >= 0):
        return UNKNOWN
    return x[:at] + (x[at + count:] if count is not None else '')


def formatted(first, args):
    has = list(pieces(args))
    parts = re.split(r'\{(\d{1,2})[^{}]{0,20}\}', say(first))              # (text, number, text, number, ... text)
    return upto(x if not i % 2 else say(has[int(x)]) if int(x) < len(has) else UNKNOWN for i, x in enumerate(parts))


def _joined(by, *rest):
    by = say(_letter(by))
    return upto((by if i else '') + say(x) for i, x in enumerate(pieces(rest)))


SAME = lambda a=UNKNOWN, *_: a                                          # noqa: E731
_DECODED = _of_strings(lambda x, *_: urllib.parse.unquote_plus(x)[:MOST_TEXT])
FUNCTIONS = {
    'string..ctor': _new_text,
    'string.substring': lambda a, start, count=None: _part(a, start, count), 'string.remove': _of_strings(_remove), 'string.insert': _of_strings(_insert), 'string.split': _split,
    'string.tochararray': lambda a, *part: Row(map(ord, x), 'char') if (x := _part(a, *part)) != UNKNOWN else UNKNOWN,
    'string.get_chars': _code, 'string.get_length': _length, 'string.replace': _replace,
    'string.tolower': _of_strings(lambda x, *_: x.lower()), 'string.toupper': _of_strings(lambda x, *_: x.upper()),
    'string.concat': lambda *a: upto(say(x) for x in pieces(a)),
    'string.format': lambda a=UNKNOWN, *rest: formatted(a, rest), 'string.join': _joined,
    'array.reverse': _turn, 'enumerable.reverse': _turned, 'strings.strreverse': _turned, 'memoryextensions.reverse': _turn, 'memoryextensions.asspan': SAME,
    'enumerable.toarray': SAME, 'enumerable.tolist': SAME, 'enumerable.asenumerable': SAME, 'enumerable.cast': SAME,
    'strings.chr': _letter, 'strings.chrw': _letter, 'convert.tochar': _letter, 'char.convertfromutf32': _letter, 'char.parse': SAME,
    'strings.asc': _code, 'strings.ascw': _code, 'strings.len': _length,
    'strings.mid': lambda a, start=1, *count: _part(a, start - 1 if isinstance(start, int) else start, *count),
    'strings.left': lambda a, n=0: _part(a, 0, n), 'strings.right': lambda a, n=0: _part(a, max(len(text(a) or '') - n, 0) if isinstance(n, int) else n),
    'strings.replace': _replace, 'strings.split': lambda a, by=' ', *_: _split(a, by), 'strings.join': lambda a=UNKNOWN, by=' ', *_: _joined(by, a),
    'convert.tobyte': _to_number, 'convert.toint32': _to_number, 'convert.touint32': _to_number, 'convert.toint16': _to_number, 'convert.touint16': _to_number,
    'convert.toint64': _to_number, 'int32.parse': _to_number, 'byte.parse': _to_number, 'conversions.tointeger': _to_number, 'conversions.tobyte': _to_number,
    'convert.tostring': lambda a=UNKNOWN, *_: say(a), 'conversions.tostring': lambda a=UNKNOWN, *_: say(a), 'conversions.tochararrayrankone': lambda a=UNKNOWN: FUNCTIONS['string.tochararray'](a),
    'object.tostring': lambda a=UNKNOWN, *_: say(a), 'char.tostring': lambda a=UNKNOWN, *_: _letter(a), 'int32.tostring': lambda a=UNKNOWN, *_: say(a),
    'regex.replace': lambda a, p=None, new=None, *_: _of_strings(_pattern)(a, p, new) if new is not None else UNKNOWN,
    'regex.split': lambda a, p=None, *_: _of_strings(_pattern)(a, p),
    'regex.unescape': _of_strings(lambda x: re.sub(r'\\(?:u([0-9a-f]{4})|x([0-9a-f]{2})|([^\w\s]))', lambda m: chr(int(m[1] or m[2], 16)) if m[1] or m[2] else m[3], x, flags=re.I)),
    'uri.unescapedatastring': _of_strings(lambda x: urllib.parse.unquote(x)), 'webutility.urldecode': _DECODED, 'httputility.urldecode': _DECODED,
    'webutility.htmldecode': _of_strings(lambda x: html.unescape(x)), 'httputility.htmldecode': _of_strings(lambda x: html.unescape(x)),
    'convert.fromhexstring': _of_strings(_from_hex),
    'encoding.getstring': _get_string,
    'memorystream..ctor': lambda a='', *_: Stream(data(a) or '') if not isinstance(a, int) else Stream(), 'memorystream.toarray': lambda a, *_: rows(a.data) if isinstance(a, Stream) and a.data else UNKNOWN,
    'gzipstream..ctor': _unpacked, 'deflatestream..ctor': _unpacked, 'streamreader..ctor': SAME, 'stream.copyto': _pour, 'stream.write': _write, 'memorystream.write': _write,
    'textreader.readtoend': lambda a, *_: decoded(a.data) if isinstance(a, Stream) and a.data else UNKNOWN,
    'list`1..ctor': lambda a=None, *_: Row(a.has, a.kind) if isinstance(a, Row) else Row(), 'list`1.add': _add, 'list`1.toarray': SAME, 'list`1.get_item': _item, 'list`1.get_count': _length,
    'list`1.reverse': _turn,
    'stringbuilder..ctor': lambda a='', *_: Build('' if isinstance(a, int) else say(a)),
    'stringbuilder.append': _append, 'stringbuilder.appendline': lambda b, x='', *_: _append(b, say(x) + '\n'), 'stringbuilder.insert': _built(_insert),
    'stringbuilder.replace': _built(lambda x, old=None, new=None, *_: _replace(x, old, new)), 'stringbuilder.remove': _built(_remove), 'stringbuilder.clear': _built(lambda x: ''),
    'stringbuilder.appendformat': lambda b, a=UNKNOWN, *rest: _append(b, formatted(a, rest)), 'stringbuilder.get_length': _length, 'stringbuilder.get_chars': _code,
}
_ONE = lambda f: lambda a, *rest: int(f(chr(a) if isinstance(a, int) else a)) if isinstance(a, int) and 0 <= a < 0x110000 or isinstance(a, str) and a != UNKNOWN else UNKNOWN  # noqa: E731
_TWO = lambda f: lambda a, b, *rest: UNKNOWN if text(a) is None or _letter(b) == UNKNOWN else int(f(text(a), _letter(b)))      # noqa: E731
FUNCTIONS.update({
    'char.isletter': _ONE(str.isalpha), 'char.isdigit': _ONE(str.isdigit), 'char.isupper': _ONE(str.isupper), 'char.islower': _ONE(str.islower), 'char.isletterordigit': _ONE(str.isalnum),
    'char.iswhitespace': _ONE(str.isspace), 'char.toupper': _ONE(lambda x: ord(x.upper()[0])), 'char.tolower': _ONE(lambda x: ord(x.lower()[0])),
    'string.op_equality': _TWO(str.__eq__), 'string.op_inequality': _TWO(str.__ne__), 'string.equals': _TWO(str.__eq__), 'string.contains': _TWO(lambda a, b: b in a),
    'string.startswith': _TWO(str.startswith), 'string.endswith': _TWO(str.endswith), 'string.indexof': _TWO(str.find),
    'string.isnullorempty': lambda a: UNKNOWN if text(a) is None and a != 0 else int(not a or not text(a)),
    'enumerable.range': lambda a, n: Row(range(a, a + min(n, MOST_ITEMS))) if isinstance(a, int) and isinstance(n, int) else UNKNOWN,
    'enumerable.count': _length, 'array.get_length': _length, 'enumerable.elementat': _item,
    'encoding.get_unicode': lambda: 'unicode',
    'math.abs': lambda a: abs(a) if isinstance(a, int) else UNKNOWN, 'math.min': lambda a, b: min(a, b) if isinstance(a, int) and isinstance(b, int) else UNKNOWN,
    'math.max': lambda a, b: max(a, b) if isinstance(a, int) and isinstance(b, int) else UNKNOWN,
})
FUNCTIONS['string.tolowerinvariant'], FUNCTIONS['string.toupperinvariant'] = FUNCTIONS['string.tolower'], FUNCTIONS['string.toupper']
FUNCTIONS['stringbuilder.tostring'] = lambda b, *part: _part(b, *part) if part else say(b)
FUNCTIONS['streamreader.readtoend'] = FUNCTIONS['textreader.readtoend']
for _name in ('utf8encoding', 'asciiencoding', 'unicodeencoding'):
    FUNCTIONS[_name + '.getstring'] = _get_string


def answer(name, args, letter=False):
    """What the function gives back, or NOT_HERE. letter: its last argument is one letter, not a number."""
    f = FUNCTIONS.get(name)
    if name in ('encoding.getbytes', 'utf8encoding.getbytes', 'asciiencoding.getbytes', 'unicodeencoding.getbytes'):
        return _get_bytes('unicode' if name.startswith('uni') or args and args[0] == 'unicode' else '', *args[1:])
    if not f:
        return NOT_HERE
    if letter and args and isinstance(args[-1], int):
        args = [*args[:-1], _letter(args[-1])]
    try:
        return f(*args)
    except (TypeError, ValueError, IndexError, OverflowError, re.error):     # (another form of the function than the ones known here)
        return UNKNOWN
