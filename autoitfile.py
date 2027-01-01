# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Reads the script in programs made with AutoIt and in its .a3x files, which is packed and scrambled there.

Behind a mark of 20 bytes and the version (EA05: up to AutoIt 3.2.5, EA06: later ones) lie records: the script, and the files that the program brings
along. Every record is scrambled with the numbers of a random generator whose start is known, and then mostly packed. Up to EA05 the script is its
text; since EA06 it is a row of tokens, of which the text is made again here. Nothing is run."""
import random
import re
import struct
import time
import zlib

MARK = bytes.fromhex('a3484bbe986c4aa9994c530a86d6487d') + b'AU3!EA0'
MOST_OUT, MOST_RECORDS, MOST_MARKS, MOST_SCRIPTS = 16 * 1024 * 1024, 2000, 16, 4
_PIECE = 1 << 16
_SCRIPTS = {b'>AUTOIT SCRIPT<': False, b'>AUTOIT UNICODE SCRIPT<': False, b'>>>AUTOIT SCRIPT<<<': True}        # (True: as tokens)
_SIGNS = ', = > < <> >= <= ( ) + - / * & [ ] == ^ += -= /= *= &= ? :'.split()           # from 0x40 on
_NOT_A_NAME, _NOT_IN_A_LINE = re.compile(r'\W'), re.compile(r'[\r\n\0]')
_KEYWORDS = ('- And Or Not If Then Else ElseIf EndIf While WEnd Do Until For Next To Step In ExitLoop ContinueLoop Select Case EndSelect Switch '
             'EndSwitch ContinueCase Dim ReDim Local Global Const Static Func EndFunc Return Exit ByRef With EndWith True False Default Null '
             'Volatile Enum').split()
# AutoIt's own functions in the order of their numbers (3.3.14 and later); * stands for the word in front of the colon
_GROUPS = '''Abs ACos AdlibRegister AdlibUnRegister Asc AscW ASin Assign ATan AutoItSetOption AutoItWinGetTitle AutoItWinSetTitle Beep
Binary:,Len,Mid,ToString Bit:AND,NOT,OR,Rotate,Shift,XOR BlockInput Break Call CDTray Ceiling Chr ChrW Clip:Get,Put Console:Read,Write,WriteError
Control:Click,Command,Disable,Enable,Focus,GetFocus,GetHandle,GetPos,GetText,Hide,ListView,Move,Send,SetText,Show,TreeView Cos Dec
Dir:Copy,Create,GetSize,Move,Remove Dll:Call,CallAddress,CallbackFree,CallbackGetPtr,CallbackRegister,Close,Open
DllStruct:Create,GetData,GetPtr,GetSize,SetData Drive:GetDrive,GetFileSystem,GetLabel,GetSerial,GetType,MapAdd,MapDel,MapGet,SetLabel,SpaceFree,SpaceTotal,Status
DummySpeedTest Env:Get,Set,Update Eval Execute Exp
File:ChangeDir,Close,Copy,CreateNTFSLink,CreateShortcut,Delete,Exists,FindFirstFile,FindNextFile,Flush,GetAttrib,GetEncoding,GetLongName,GetPos,GetShortcut
File:GetShortName,GetSize,GetTime,GetVersion,Install,Move,Open,OpenDialog,Read,ReadLine,ReadToArray,Recycle,RecycleEmpty,SaveDialog,SelectFolder,SetAttrib
File:SetEnd,SetPos,SetTime,Write,WriteLine Floor FtpSetProxy FuncName GUICreate
GUICtrlCreate:Avi,Button,Checkbox,Combo,ContextMenu,Date,Dummy,Edit,Graphic,Group,Icon,Input,Label,List,ListView,ListViewItem,Menu,MenuItem,MonthCal,Obj
GUICtrlCreate:Pic,Progress,Radio,Slider,Tab,TabItem,TreeView,TreeViewItem,Updown
GUICtrl:Delete,GetHandle,GetState,Read,RecvMsg,RegisterListViewSort,SendMsg,SendToDummy
GUICtrlSet:BkColor,Color,Cursor,Data,DefBkColor,DefColor,Font,Graphic,Image,Limit,OnEvent,Pos,Resizing,State,Style,Tip
GUI:Delete,GetCursorInfo,GetMsg,GetStyle,RegisterMsg,SetAccelerators,SetBkColor,SetCoord,SetCursor,SetFont,SetHelp,SetIcon,SetOnEvent,SetState,SetStyle
GUI:StartGroup,Switch Hex HotKeySet HttpSet:Proxy,UserAgent HWnd Inet:Close,Get,GetInfo,GetSize,Read
Ini:Delete,Read,ReadSection,ReadSectionNames,RenameSection,Write,WriteSection InputBox Int
Is:Admin,Array,Binary,Bool,Declared,DllStruct,Float,Func,HWnd,Int,Keyword,Map,Number,Obj,Ptr,String Log Map:Append,Exists,Keys,Remove MemGetStats Mod
Mouse:Click,ClickDrag,Down,GetCursor,GetPos,Move,Up,Wheel MsgBox Number Obj:Create,CreateInterface,Event,Get,Name OnAutoItExit:Register,UnRegister Opt Ping
Pixel:Checksum,GetColor,Search Process:Close,Exists,GetStats,List,SetPriority,Wait,WaitClose Progress:Off,On,Set Ptr Random
Reg:Delete,EnumKey,EnumVal,Read,Write Round Run:,As,AsWait,Wait Send SendKeepActive SetError SetExtended ShellExecute ShellExecuteWait Shutdown Sin Sleep
Sound:Play,SetWaveVolume Splash:ImageOn,Off,TextOn Sqrt SRandom StatusbarGetText StderrRead StdinWrite StdioClose StdoutRead
String:,AddCR,Compare,Format,FromASCIIArray,InStr,IsAlNum,IsAlpha,IsASCII,IsDigit,IsFloat,IsInt,IsLower,IsSpace,IsUpper,IsXDigit,Left,Len,Lower,Mid,RegExp
String:RegExpReplace,Replace,Reverse,Right,Split,StripCR,StripWS,ToASCIIArray,ToBinary,TrimLeft,TrimRight,Upper Tan
TCP:Accept,CloseSocket,Connect,Listen,NameToIP,Recv,Send,Shutdown,Startup Timer:Diff,Init ToolTip TrayCreateItem TrayCreateMenu TrayGetMsg
TrayItem:Delete,GetHandle,GetState,GetText,SetOnEvent,SetState,SetText TraySet:Click,Icon,OnEvent,PauseIcon,State,ToolTip TrayTip UBound
UDP:Bind,CloseSocket,Open,Recv,Send,Shutdown,Startup VarGetType
Win:Activate,Active,Close,Exists,Flash,GetCaretPos,GetClassList,GetClientSize,GetHandle,GetPos,GetProcess,GetState,GetText,GetTitle,Kill,List,MenuSelectItem
Win:MinimizeAll,MinimizeAllUndo,Move,SetOnTop,SetState,SetTitle,SetTrans,Wait,WaitActive,WaitClose,WaitNotActive'''
_FUNCTIONS = [g.partition(':')[0] + x for g in _GROUPS.split() for x in g.partition(':')[2].split(',')]


class Bad(ValueError):
    """Not a container that can be read."""


class Late(Exception):
    """The time is up."""


def _xor(a, b):
    return (int.from_bytes(a, 'little') ^ int.from_bytes(b, 'little')).to_bytes(len(a), 'little')


def _twister(seed, raw, until):
    """EA05: the Mersenne Twister, begun with one number; of each of its numbers the bits 1 to 8 are used."""
    state = [seed & 0xFFFFFFFF]
    for i in range(1, 624):
        state.append((0x6C078965 * (state[-1] ^ state[-1] >> 30) + i) & 0xFFFFFFFF)
    source, out = random.Random(), []
    source.setstate((3, tuple(state) + (624,), None))
    for at in range(0, len(raw), _PIECE):
        if time.time() > until:
            raise Late
        part = raw[at:at + _PIECE]
        out.append(_xor(part, (source.getrandbits(32 * len(part)) >> 1).to_bytes(4 * len(part), 'little')[::4]))
    return b''.join(out)


def _rotator(seed, raw, until):
    """EA06: each number is the sum of the one 17 back, turned left by 9 bits, and the one 10 back, turned left by 13. Of every second number
    the top 8 bits are used. (Nine numbers are thrown away at the start.)"""
    first = []
    for _ in range(17):
        seed = (1 - seed * 0x53A9B4FB) & 0xFFFFFFFF
        first.append(seed)
    s, out, lead = first[:1] + first[:0:-1], [], 9                  # (the table is used from its end to its start)
    for at in range(0, len(raw), _PIECE):
        if time.time() > until:
            raise Late
        part = raw[at:at + _PIECE]
        put = s.append
        for n in range(17, 17 + lead + 2 * len(part)):
            a, b = s[n - 17], s[n - 10]
            put((a << 9) + (a >> 23) + (b << 13) + (b >> 19) & 0xFFFFFFFF)
        out.append(_xor(part, bytes([x >> 24 for x in s[18 + lead::2]])))
        s, lead = s[-17:], 0
    return b''.join(out)


def unpack(raw, until, room=MOST_OUT):
    """(contents, True if that is all of them) of something packed: its version, its size, then bits. A bit says whether 8 bits for a byte follow or
    15 for how far back and up to five numbers for how much is to be repeated from there."""
    if raw[:4] not in (b'EA05', b'EA06') or len(raw) < 8:
        raise Bad('an unknown way of packing')
    size, plain = struct.unpack_from('>I', raw, 4)[0], raw[3:4] == b'6'
    most, out = min(size, room), bytearray()
    at, bits, have, steps = 8, 0, 0, 0
    while len(out) < most:
        steps += 1
        if not steps & 0x3FFF and time.time() > until:
            return bytes(out), False
        if have < 41:                                               # (enough for everything up to the repeated numbers)
            part = raw[at:at + 32]
            if part:
                bits, have, at = (bits & (1 << have) - 1) << 8 * len(part) | int.from_bytes(part, 'big'), have + 8 * len(part), at + len(part)
        if have < 9:
            return bytes(out), False
        have -= 1
        if (bits >> have & 1) == plain:
            have -= 8
            out.append(bits >> have & 0xFF)
            continue
        have -= 15
        if have < 2:
            return bytes(out), False
        back, n = bits >> have & 0x7FFF, 0
        for width, base in ((2, 3), (3, 6), (5, 13), (8, 44), (8, 299)):
            have -= width
            if have < 0:
                return bytes(out), False
            x = bits >> have & (1 << width) - 1
            n = base + x
            if x < (1 << width) - 1:
                break
        else:
            while x == 255 and n < most:                        # ("and that many more", as often as it takes)
                if have < 8:
                    part = raw[at:at + 32]
                    if not part:
                        return bytes(out), False
                    bits, have, at = (bits & (1 << have) - 1) << 8 * len(part) | int.from_bytes(part, 'big'), have + 8 * len(part), at + len(part)
                have -= 8
                x = bits >> have & 0xFF
                n += x
        if not 0 < back <= len(out):
            return bytes(out), False
        n = min(n, most - len(out))
        part = bytes(out[len(out) - back:len(out) - back + n])
        out += (part * (n // back + 1))[:n] if n > back else part
    return bytes(out), most == size


def _said(raw, at):
    """(text, where it ends) of a text in the tokens: its length, then that many characters, each scrambled with the length."""
    n = struct.unpack_from('<I', raw, at)[0]
    part = raw[at + 4:at + 4 + 2 * n]
    if len(part) < 2 * n:
        raise Bad('ends early')
    return _xor(part, struct.pack('<H', n & 0xFFFF) * n).decode('utf-16-le', 'replace'), at + 4 + 2 * n


def source(raw, until):
    """(text, True if that is all of it) of a script that is stored as tokens."""
    if len(raw) < 4:
        return '', False
    lines, line, before, at, steps, done, out, whole = struct.unpack_from('<I', raw)[0], [], '', 4, 0, 0, [], True
    try:
        while done < lines:
            kind = raw[at]
            at += 1
            steps += 1
            if not steps & 0x3FFF and time.time() > until:
                whole = False
                break
            if kind == 0x7F:
                out.append(''.join(line))
                line, before, done = [], '', done + 1
                continue
            sign = ''
            if 0x40 <= kind < 0x40 + len(_SIGNS):
                text = sign = _SIGNS[kind - 0x40]
            elif kind in (0, 1):
                number = struct.unpack_from('<I', raw, at)[0]
                at += 4
                names = _FUNCTIONS if kind else _KEYWORDS
                known = number < len(names) and (kind or number)
                text, whole = names[number] if known else f'_unknown{number}', whole and bool(known)
                sign = '' if kind else 'word'
            elif kind == 5:
                text, at = str(struct.unpack_from('<i', raw, at)[0]), at + 4
            elif kind == 0x10:
                text, at = str(struct.unpack_from('<q', raw, at)[0]), at + 8
            elif kind == 0x20:
                text, at = repr(struct.unpack_from('<d', raw, at)[0]), at + 8
            elif 0x30 <= kind <= 0x37:
                text, at = _said(raw, at)
                text = _NOT_IN_A_LINE.sub(' ', text)
                if kind == 0x36:
                    text = '"' + text.replace('"', '""') + '"'
                elif kind != 0x37:                                  # (a directive keeps its text as it is)
                    text = {0x32: '@', 0x33: '$', 0x35: '.'}.get(kind, '') + _NOT_A_NAME.sub('_', text)
                sign = 'word' if kind == 0x30 else ''
            else:
                whole = False                                       # (how long an unknown one is cannot be known)
                break
            # before: what stands in front: a sign, 'word' for a keyword, 'x' for anything that has a value, '' at the start of a line
            if line and before not in ('(', '[', 'minus') and text not in (')', ']', ',') and not (before in (')', ']', 'x') and (
                    text in ('(', '[') or kind == 0x35)):
                line.append(' ')
            line.append(text)
            before = 'minus' if text == '-' and before not in (')', ']', 'x') else sign or 'x'
    except (struct.error, IndexError, Bad):
        whole = False
    if line:
        out.append(''.join(line))
    return '\n'.join(out) + '\n', whole


def _records(data, at, end, until):
    """[(kind, contents as they lie there, packed?, sound?)] of one container whose version stands at `at`, and whether all of them were read."""
    new = bytes(data[at:at + 4]) == b'EA06'
    mark, kind_n, kind_s, name_n, size_x, sum_x, body = (
        (0x18EE, 0xADBC, 0xB33F, 0xF820, 0x87BC, 0xA685, 0x2477) if new else (0x16FA, 0x29BC, 0xA25E, 0x29AC, 0x45AA, 0xC3D2, 0x22AF))
    clear, wide = (_rotator, 2) if new else (_twister, 1)
    if not new:
        body += sum(bytes(data[at + 4:at + 20]))
    at += 20
    out, scripts = [], 0
    for _ in range(MOST_RECORDS):
        if clear(mark, bytes(data[at:at + 4]), until) != b'FILE':
            return out, bool(out)                                   # (what follows the last record is no record)
        if at + 12 > end or time.time() > until:
            return out, False
        n = struct.unpack_from('<I', data, at + 4)[0] ^ kind_n
        kind = b''
        if n <= 64:
            kind = clear(kind_s + n, bytes(data[at + 8:at + 8 + n * wide]), until)
            kind = kind.decode('utf-16-le', 'replace').encode('ascii', 'replace') if new else kind
        at += 8 + n * wide
        if at + 4 > end:
            return out, False
        at += 4 + (struct.unpack_from('<I', data, at)[0] ^ name_n) * wide
        if at + 29 > end:
            return out, False
        packed, size, _, check = struct.unpack_from('<BIII', data, at)
        size, check, at = size ^ size_x, check ^ sum_x, at + 29
        raw = None
        if kind in _SCRIPTS and scripts < MOST_SCRIPTS:
            scripts += 1
            raw = clear(body, bytes(data[at:min(at + size, end, at + MOST_OUT)]), until)
        out.append((kind, raw, bool(packed), raw is not None and len(raw) == size and zlib.adler32(raw) == check))
        at += size
        if at > end:
            return out, False
    return out, False


def read(data, places, seconds=6):
    """([script], True if nothing was left out, how many other files it brings along); ([], False, 0) where there is none that can be read. places:
    [(start, end)] in which the mark of a container is looked for."""
    until, scripts, whole, others, seen, room = time.time() + seconds, [], True, 0, set(), MOST_OUT
    for lo, hi in places:
        at, tries = data.find(MARK, lo, hi), 0
        while at >= 0 and tries < MOST_MARKS and len(seen) < 4 * MOST_MARKS:
            tries += 1
            start = at + len(MARK) - 3
            if start not in seen and bytes(data[start:start + 4]) in (b'EA05', b'EA06'):
                seen.add(start)
                try:
                    found, all_read = _records(data, start, hi, until)
                    for kind, raw, packed, sound in found:
                        if raw is None:
                            others, whole = others + (kind[:1] != b'>'), whole and kind not in _SCRIPTS       # (others in > < are remarks)
                            continue
                        raw, full = unpack(raw, until, room) if packed else (raw[:room], len(raw) <= room)
                        room -= len(raw)
                        text, clean = source(raw, until) if _SCRIPTS[kind] else (raw, True)
                        text = text.encode('utf-8', 'replace') if isinstance(text, str) else text
                        whole = whole and full and clean and sound
                        if text.strip() and text not in scripts and len(scripts) < MOST_SCRIPTS:
                            scripts.append(text)
                    whole = whole and all_read
                except Bad:
                    whole = False
                except Late:
                    return scripts, False, others
            at = data.find(MARK, at + 1, hi)
        whole = whole and at < 0
    return scripts, whole and bool(scripts), others
