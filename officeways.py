# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The rarer ways in which an Office document starts something: a PowerPoint shape that runs a program, the old macro sheets of Excel, an
add-in the document brings along, DDE links in documents that are plain text or OpenDocument, and links to a program on a far share.
Everything is only read."""
import html
import re
import struct
import urllib.parse

MB = 1024 * 1024
SHAPE = 'presentation with a shape that starts a program with a command when it is clicked or touched'
SHAPE_FAR = 'presentation with a shape that starts a program on another computer'
SHEET = 'old Excel macro sheet that runs by itself when opened and starts a program'
SHEET_FAR = 'old Excel macro sheet that runs by itself when opened and starts a command or fetches something from the internet'
ADDIN = 'has Office install an add-in from a bare address or a far share'
ADDIN_WEB = 'has Office install an add-in from a website'
FAR_START = 'starts a program that lies on a share of an unknown computer on the internet'

_ELEMENT = re.compile(r'<(?:\w{1,20}:)?hlink\w{0,12}\b([^<>]{0,4000})>', re.I)
_RELATION = re.compile(r'<(?:\w{1,20}:)?relationship\b([^<>]{0,9000})>', re.I)
_VALUE = re.compile(r'([\w:]{1,40})\s{0,5}=\s{0,5}(?:"([^"]{0,8000})"|\'([^\']{0,8000})\')')
_FORMULA = re.compile(r'<(?:\w{1,20}:)?f\b[^<>]{0,300}>([^<]{1,100000})<', re.I)          # (8,192 signs, each of which can be written as &#00065;)
_BY_ITSELF = re.compile(r'(?:_xlnm\.)?auto_(?:open|close|activate|deactivate)', re.I)
_STARTS = re.compile(r'(?<![\w.])(?:ex' r'ec|(?:call|register)\s{0,5}\(\s{0,5}"(?:url' r'mon|shell32|kernel32|wininet|advpack|zipfldr)[^"]{0,20}")\s{0,5}[(,]', re.I)
_WRITES = re.compile(r'(?<![\w.])formula(?:\.fill)?\s{0,5}\(', re.I)
_LETTER = re.compile(r'(?<![\w.])char\s{0,5}\(\s{0,5}(\d{1,3})\s{0,5}\)', re.I)
_ADDRESS = re.compile(r'(?:(?:https?|ftp|file):|\\\\)[^\s"\'<>|,;)]{4,2000}', re.I)
_PLACE_OF = re.compile(r'name\s{0,5}=\s{0,5}["\']_assemblylocation["\'][^<]{0,500}<[^<>]{0,100}>([^<]{1,4000})<', re.I)
_ODF_CALL = re.compile(r'\bdde\s{0,5}\(\s{0,5}"([^"]{1,300})"\s{0,5}[;,]\s{0,5}"([^"]{1,4000})"', re.I)
_ODF_LINK = re.compile(r'<[\w:-]{1,40}dde-(?:source|connection-decl)\b([^<>]{0,9000})>', re.I)
_OFFICE_TEXT = re.compile(r'progid\s{0,5}=\s{0,5}"(?:word|excel|powerpoint)\.|urn:schemas-microsoft-com:office|schemas\.microsoft\.com/office/|oasis:names:tc:opendocument', re.I)
_TOKEN = re.compile(rb'[\x22\x42\x62][\x01-\x1e][\x6e\x95\x96]\x00')          # a macro sheet's call of: start, register, call
_OLD_ACTION = re.compile(rb'\xf3\x0f\x10\x00\x00\x00.{8}\x02.{7}..\xba\x0f(....)', re.S)
_TO_THE_END = re.compile(rb'(?:[^\0].|\0[^\0]){0,8000}', re.S)
_PART = re.compile(r'<(?:\w{1,20}:)?(?:override|default)\b([^<>]{0,9000})>', re.I)
_BARE_HOST = re.compile(r'\d{1,3}(?:\.\d{1,3}){3}')
_LAUNCH_FILE = re.compile(rb'/F\s{0,9}\(((?:\\.|[^\\)]){1,1000})\)', re.S)


def far_program(address):
    """Whether this names a program or script on a share of a computer with no name, or one that is reached through the web (name@port)."""
    import engine as E
    u = urllib.parse.unquote(address.strip().strip('"').replace('\\', '/'))
    m = re.match(r'(?:file:)?/{2,9}([^/?#]{1,255})/([^?#]{1,2000})', u, re.I)
    return bool(m and ('@' in m[1] or _BARE_HOST.fullmatch(m[1])) and E.ext_of(m[2].strip()) in E.DANGEROUS and E.far_address('file://' + m[1] + '/a'))


def launched(b):
    """Whether a PDF starts a program on a far share."""
    for m in list(re.finditer(rb'/Launch', b))[:50]:
        for f in _LAUNCH_FILE.findall(b[max(0, m.start() - 1500):m.end() + 1500]):
            if far_program(re.sub(r'\\(.)', r'\1', f.decode('latin1'))):
                return True
    return False


def _values(element):
    return {k.lower().rsplit(':', 1)[-1]: html.unescape(a or b) for k, a, b in _VALUE.findall(element)}


def _shell(text):
    import engine as E
    return bool(re.search(r'(?<![\w.-])' + E._DDE_NAMES.replace('explorer|', '').replace('|control|hh', '') + r'(?:\.exe)?(?![\w-])', text, re.I))


def _far(text):
    import engine as E
    return any(E.far_address(x) for x in _ADDRESS.findall(text)[:200])


def shapes(slide, relations):
    """[(points, reason, command)] for a slide whose shapes start something."""
    if 'ppaction://' not in slide:
        return []
    targets = {}
    for m in _RELATION.findall(relations):
        v = _values(m)
        targets[v.get('id', '')] = v.get('target', '')
    out = []
    for action, target in dict.fromkeys((v.get('action', '').lower()[:30], targets.get(v.get('id', ''), '')) for v in map(_values, _ELEMENT.findall(slide))):
        target = urllib.parse.unquote(target)
        if action.startswith('ppaction://program') and target:
            target = re.sub(r'^file:/{0,3}(?=[a-z]:|[^/\\])', '', target, flags=re.I)
            if far_program(target):
                out.append((45, SHAPE_FAR, ''))
            elif _shell(target):
                out.append((45 if _far(target) else 30, SHAPE, target))
        elif action.startswith('ppaction://hlinkfile') and far_program(target):
            out.append((45, SHAPE_FAR, ''))
    return sorted(out, reverse=True)[:1]


def old_shapes(stream):
    """The same for the stream of a .ppt: a record that says "run a program", and behind it the one with the command."""
    out = []
    for m in _OLD_ACTION.finditer(stream):
        n = struct.unpack('<I', m[1])[0]
        # (a command ends at the first zero, so records that reach into each other are not read again and again)
        target = re.sub(r'^file:/{0,3}(?=[a-z]:|[^/\\])', '', _TO_THE_END.match(stream, m.end(), min(m.end() + min(n, 16_000), len(stream)))[0].decode('utf-16-le', 'ignore'), flags=re.I)
        if far_program(target):
            out.append((45, SHAPE_FAR, ''))
        elif _shell(target):
            out.append((45 if _far(target) else 30, SHAPE, target))
        if len(out) >= 100:
            break
    return sorted(out, reverse=True)[:1]


def macro_sheet(formulas, by_itself):
    """(points, reason, what it says) for the formulas of an old macro sheet, or None."""
    text = '\n'.join(formulas)
    if _LETTER.search(text):                                # letters given by their numbers, and pieces put together
        letters = len(_LETTER.findall(text))
        text = _LETTER.sub(lambda m: '"' + chr(min(int(m[1]), 255)).replace('"', "'") + '"', text)
    else:
        letters = 0
    text = re.sub(r'"\s{0,5}&\s{0,5}"', '', text)
    starts = bool(_STARTS.search(text)) or letters >= 20 and bool(_WRITES.search(text))
    if not starts or not by_itself:
        return None
    return (45, SHEET_FAR, text) if _shell(text) or _far(text) else (30, SHEET, text)


def _token_sheet(b, by_itself):
    if not by_itself or not _TOKEN.search(b):
        return None
    wide = re.sub(rb'([\x20-\x7e])\x00', rb'\1', b)
    text = '\n'.join(x.decode('latin1') for x in re.findall(rb'[\x20-\x7e]{4,2000}', wide)[:5000])
    return (45, SHEET_FAR, text) if _shell(text) or _far(text) else (30, SHEET, '')


def old_workbook(stream):
    """The same for the stream of an .xls: its records say which sheets are macro sheets and which names run by themselves."""
    i, sheets, by_itself, formulas = 0, 0, False, []
    name_at = 14 if stream[:2] == b'\x09\x08' and stream[4:6] == b'\0\5' else 15              # (Excel 5 and 95 have one byte less in front of a name)
    while i + 4 <= len(stream):
        kind, n = struct.unpack_from('<HH', stream, i)
        body = stream[i + 4:i + 4 + n]
        i += 4 + n
        if kind == 0x85 and len(body) >= 6:                         # (the last record can be cut short)
            sheets += body[5] == 1
        elif kind == 0x18 and len(body) >= 16 and body[3]:
            flags = struct.unpack_from('<H', body)[0]
            name = body[name_at:name_at + body[3]]
            by_itself |= bool(flags & 0x20 and name[:1] in (b'\1', b'\2', b'\x0a', b'\x0b')) or bool(_BY_ITSELF.match(name.decode('latin1')))
        elif kind in (6, 0x206, 0x406) and (b'\x17' in body or _TOKEN.search(body)):      # (most only count: a heap of them must not hide the others)
            formulas.append(body)
    return _token_sheet(b'\0\0\0\0'.join(formulas), by_itself) if sheets else None


def add_in(text):
    """(points, reason) for the place from which a document has Office install an add-in, or None."""
    import engine as E
    for place in _PLACE_OF.findall(text)[:20]:
        place = html.unescape(place).split('|')[0].strip()
        if not E.far_address(place):
            continue
        if not re.match(r'https?:', place, re.I) or _BARE_HOST.match(re.sub(r'^https?:/{1,9}', '', place, flags=re.I)):
            return 45, ADDIN
        return 10, ADDIN_WEB
    return None


def links(text):
    """(program, what it is asked for) of the DDE links in an OpenDocument text."""
    text, out = text[:16 * MB], []
    if 'dde' not in text.lower():
        return out
    for m in _ODF_LINK.findall(text)[:5000]:
        v = {k.rsplit('-', 1)[-1]: x for k, x in ((k.lower(), html.unescape(a or b)) for k, a, b in re.findall(
            r'dde-(application|topic|item)\s{0,5}=\s{0,5}(?:"([^"]{0,8000})"|\'([^\']{0,8000})\')', m, re.I))}
        out.append((v.get('application', ''), v.get('topic', '') + ' ' + v.get('item', '')))
    return out + _ODF_CALL.findall(html.unescape(text))[:5000]


def package(r, zf, infos, ctx):
    """An Office document of the zip kind."""
    import engine as E
    parts = {zi.filename.lower().replace('\\', '/').lstrip('/'): zi for zi in infos[:100_000]}
    left = [64 * MB]

    def read(name):
        zi = parts.get(name)
        if zi is None or left[0] <= 0:
            return b''
        try:
            with zf.open(zi) as fh:
                b = fh.read(min(16 * MB, left[0]))
        except Exception:
            return b''                                      # (said when the files inside are opened)
        if len(b) < zi.file_size:
            E.incomplete(r, 'not every part of this document was read (time/size limit)', 0)
        left[0] -= len(b)
        ctx['budget'] -= len(b)
        return b

    def text(name):
        return as_text(read(name))

    def as_text(b):
        return b.decode('utf-16' if b[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8', 'replace')

    # What a part is, the list of kinds says; its name and folder can be anything
    kinds, ends = {}, {}
    for v in map(_values, _PART.findall(text('[content_types].xml'))):
        if 'partname' in v:
            kinds[urllib.parse.unquote(v['partname']).lower().lstrip('/')] = v.get('contenttype', '').lower()
        else:
            ends[v.get('extension', '').lower()] = v.get('contenttype', '').lower()
    kinds = {name: kinds.get(name) or ends.get(name.rpartition('.')[2], '') for name in parts}
    books = [x for x in parts if x in ('xl/workbook.xml', 'xl/workbook.bin') or '.main' in kinds[x] and ('spreadsheetml' in kinds[x] or 'ms-excel' in kinds[x])]
    found, by_itself = [], None
    for name in parts:
        if E.ctx_expired(ctx) or left[0] <= 0:
            E.incomplete(r, 'not every part of this document was read (time/size limit)', 0)
            break
        if 'presentationml.slide' in kinds[name] or re.fullmatch(r'ppt/(?:slides|slidelayouts|slidemasters)/[^/]{1,200}\.xml', name):
            slide = text(name)
            if 'ppaction://' in slide:
                folder, _, own = name.rpartition('/')
                found += shapes(slide, text(f'{folder}/_rels/{own}.rels'.lstrip('/')))
        elif 'macrosheet' in kinds[name] or name.startswith('xl/macrosheets/') and name.endswith(('.xml', '.bin')):
            if by_itself is None:
                by_itself = any(_BY_ITSELF.search(read(x).replace(b'\0', b'').decode('latin1')) for x in books[:5])
            if not by_itself:                                   # (only what runs by itself counts)
                continue
            b = read(name)
            got = (macro_sheet([html.unescape(x) for x in _FORMULA.findall(as_text(b))], by_itself)
                   if b[:2] in (b'\xff\xfe', b'\xfe\xff') or b.lstrip(b'\xef\xbb\xbf \t\r\n')[:1] == b'<' else _token_sheet(b, by_itself))
            found += [got] if got else []
        elif name == 'docprops/custom.xml':
            got = add_in(text(name))
            found += [got + ('',)] if got else []
        elif name == 'content.xml' and 'mimetype' in parts:
            E.dde_check(r, links(text(name)), ctx)
    told(r, found, ctx)


def told(r, found, ctx):
    import engine as E
    for points, reason, command in found[:5]:
        E.add(r, points, reason)
        if command:
            E.rate_code(r, command[:200_000], ctx=ctx)


def flat(r, text, office, ctx):
    """A document that is one text: the XML forms of Word and Excel, a web page or a table in text that Excel opens by its name."""
    import engine as E
    if not office and not _OFFICE_TEXT.search(text[:20_000]):
        return
    low = text.lower()
    if 'dde' in low:
        E.dde_check(r, E.dde_fields(E.xml_fields(text)), ctx)
        if 'opendocument' in low[:20_000]:
            E.dde_check(r, links(text), ctx)
    if '|' in text:
        E.dde_check(r, E.dde_cells(html.unescape(re.sub(r'(?<=>)(?=[=+@-])|(?<=:f' r'mla=["\'])|(?<=:Formula=["\'])', '\n', text))), ctx)
    if 'xmlpackage' in low and E.remote_relationship(low):
        E.add(r, 30, 'Office document loads a remote template/object from the internet when opened')
