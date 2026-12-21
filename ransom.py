# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ransomware burst detection for the folders people keep their own files in (Documents, Desktop, Pictures...).

Windows reports each changed file name (ReadDirectoryChangesW). For a document, picture or similar file that was
written, Ellis reads its first 4 KB and asks two questions: does it still start the way that kind of file must
(a .docx with PK, a .pdf with %PDF, a .jpg with FF D8 FF...), and does it look like random bytes (encrypted)? It also
notices files renamed by adding a new ending (report.docx -> report.docx.locked) and ransom notes appearing.

Many of those in a short time is what ransomware does and ordinary work does not: saving a document keeps its
format, unzipping makes new files whose contents match their names, and renaming photos keeps their endings.

This only warns. It never stops a program or changes a file: rollback needs saved earlier versions (see Rewind)."""
import math
import os
import re
import threading
import time

WINDOW = 30.0                 # seconds of history the detector looks at
TRIGGER = 10                  # suspicious files within WINDOW that raise the alarm
NOTE_TRIGGER = 3              # ransom notes in different folders that raise the alarm on their own
SAMPLE = 4096                 # bytes read from each changed file
MAX_SAMPLES = 300             # files read per WINDOW at most, so a huge copy cannot keep the disk busy
COOLDOWN = 120.0              # seconds between two alarms

# What the start of each kind of file must look like. Several endings share a format.
MAGIC = {
    ('docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'zip', 'epub', 'vsdx'): (b'PK\x03\x04', b'PK\x05\x06'),
    ('doc', 'xls', 'ppt', 'msg', 'vsd'): (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',),
    ('pdf',): (b'%PDF',),
    ('jpg', 'jpeg'): (b'\xff\xd8\xff',),
    ('png',): (b'\x89PNG\r\n\x1a\n',),
    ('gif',): (b'GIF87a', b'GIF89a'),
    ('bmp',): (b'BM',),
    ('mp3',): (b'ID3',),                                       # or an MPEG audio frame: checked below
    ('mp4', 'mov', 'm4a', 'heic'): (None,),                    # a box name at offset 4: checked below
    ('7z',): (b"7z\xbc\xaf'\x1c",),
    ('rar',): (b'Rar!\x1a\x07',),
    ('psd',): (b'8BPS',),
    ('rtf',): (b'{\\rtf',),
}
MAGIC_OF = {e: m for exts, m in MAGIC.items() for e in exts}
BOXES = (b'ftyp', b'moov', b'mdat', b'wide', b'free', b'skip', b'pnot')       # what an MP4 or QuickTime file may start with
# A file under another format's ending (a WebP picture saved as .jpg, a JPEG named .png) is wrongly named, not
# encrypted. Only starts of three bytes or more: shorter ones turn up in random data.
KNOWN_STARTS = tuple(m for ms in MAGIC.values() for m in ms if m and len(m) >= 3) + (
    b'II*\x00', b'MM\x00*', b'OggS', b'fLaC', b'\x1a\x45\xdf\xa3', b'wOF2', b'wOFF')
OFFLINE = 0x1000 | 0x40000 | 0x400000      # not on this PC: reading it would download it from the cloud
TEXT_EXTS = {'txt', 'csv', 'md', 'json', 'xml', 'html', 'htm', 'py', 'js', 'ini', 'log', 'tex', 'srt'}
PERSONAL_EXTS = set(MAGIC_OF) | TEXT_EXTS
NOTE_RX = re.compile(r'(readme|read_me|read-me|decrypt|restore|recover|how[_ -]?to|help|instructions?|ransom|'
                     r'unlock|your[_ -]?files|!!!)[^\\/]{0,40}\.(txt|html?|hta|rtf|url)$', re.I)
NOTE_WORDS = (b'encrypted', b'decrypt', b'bitcoin', b'ransom', b'.onion', b'tor browser', b'private key', b'recover your')


def entropy(b):
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def ext_of(p):
    b = os.path.basename(p)
    i = b.rfind('.')
    return b[i + 1:].lower() if i > 0 else ''


def known_start(head):
    """Does this start like any ordinary document, picture, sound or film?"""
    if head.startswith(KNOWN_STARTS) or head[4:8] in BOXES:
        return True
    return head[:4] == b'RIFF' and head[8:12] in (b'WEBP', b'WAVE', b'AVI ')


def mpeg_frame(head):
    """The four bytes an MP3 without tags starts with, checked field by field."""
    if len(head) < 4 or head[0] != 0xFF or head[1] & 0xE0 != 0xE0:
        return False
    return head[1] & 0x18 != 0x08 and head[1] & 0x06 != 0 and head[2] >> 4 not in (0, 15) and head[2] & 0x0C != 0x0C


def looks_encrypted(path, head):
    """Why a personal file that was just written looks encrypted, or '' if it doesn't."""
    e = ext_of(path)
    if e in MAGIC_OF and len(head) >= 16:
        want = MAGIC_OF[e]
        ok = known_start(head) or any(m and head.startswith(m) for m in want) or (e == 'mp3' and mpeg_frame(head))
        if not ok and entropy(head) > 7.2:
            return f'a .{e} file no longer looks like one and its contents look encrypted'
    elif e in TEXT_EXTS and len(head) >= 256:
        printable = sum(1 for x in head if 32 <= x < 127 or x in (9, 10, 13)) / len(head)
        if printable < 0.6 and entropy(head) > 7.2 and not head.startswith((b'\xef\xbb\xbf', b'\xff\xfe', b'\xfe\xff')):
            return f'a .{e} text file now holds random-looking bytes'
    return ''


def added_ending(old, new):
    """True when a personal file was renamed by adding a new ending: photo.jpg -> photo.jpg.wncry."""
    if not new.lower().startswith(old.lower()) or len(new) <= len(old):
        return False
    extra = new[len(old):]
    return ext_of(old) in PERSONAL_EXTS and re.fullmatch(r'[._-][A-Za-z0-9._\[\]{}@-]{1,40}', extra) is not None


def read_head(path, n=SAMPLE):
    """Up to n bytes from the start, read without getting in anyone's way (b'' if it can't be opened; None if a read
    failed part way through a larger read). Python's open() on Windows does not let other
    programs rename or delete a file while it is open, and Word, Excel and many others save by renaming; so on Windows
    the file is opened with read, write and delete sharing."""
    if os.name != 'nt':
        try:
            with open(path, 'rb') as f:
                return f.read(n)
        except OSError:
            return b''
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                              wintypes.DWORD, wintypes.HANDLE]
    k.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    # GENERIC_READ, share read | write | delete, OPEN_EXISTING, sequential scan
    h = k.CreateFileW(path, 0x80000000, 0x7, None, 3, 0x08000000, None)
    if not h or h == wintypes.HANDLE(-1).value:
        return b''
    try:
        out, chunk = [], min(n, 1 << 20)
        buf = ctypes.create_string_buffer(chunk)
        got = wintypes.DWORD()
        left = n
        while left > 0:
            if not k.ReadFile(h, buf, min(chunk, left), ctypes.byref(got), None):
                return None if out or n > SAMPLE else b''
            if not got.value:
                break
            out.append(buf.raw[:got.value])
            left -= got.value
        return b''.join(out)
    finally:
        k.CloseHandle(h)


class Detector:
    """Fed file events by the watcher; calls alarm(summary, examples) when a burst looks like ransomware. Pure Python
    and clock-injectable, so it is tested in a throwaway folder."""

    def __init__(self, alarm, clock=time.monotonic, read=None):
        self.alarm, self.clock = alarm, clock
        self.read = read or self._read
        self.hits = []                      # (time, path, reason)
        self.notes = {}                     # folder -> (time, path)
        self.samples = []                   # times files were read
        self.last_alarm = -1e9
        self.renamed_from = {}              # folder -> (time, old name)
        self.lock = threading.Lock()

    @staticmethod
    def _read(path):
        try:
            if getattr(os.stat(path), 'st_file_attributes', 0) & OFFLINE:
                return b''
        except OSError:
            return b''
        return read_head(path)

    def _prune(self, now):
        self.hits = [h for h in self.hits if now - h[0] <= WINDOW]
        self.samples = [t for t in self.samples if now - t <= WINDOW]
        self.notes = {d: v for d, v in self.notes.items() if now - v[0] <= WINDOW * 4}

    def written(self, path):
        """A file was created or its contents changed."""
        now = self.clock()
        with self.lock:
            self._prune(now)
            name = os.path.basename(path)
            if NOTE_RX.search(name):
                head = self.read(path)[:SAMPLE].lower()
                if any(w in head for w in NOTE_WORDS):
                    self.notes[os.path.dirname(path).lower()] = (now, path)
            elif ext_of(path) in PERSONAL_EXTS and len(self.samples) < MAX_SAMPLES:
                self.samples.append(now)
                why = looks_encrypted(path, self.read(path))
                if why:
                    self.hits.append((now, path, why))
            self._check(now)

    def renamed(self, old, new):
        now = self.clock()
        with self.lock:
            self._prune(now)
            if added_ending(os.path.basename(old), os.path.basename(new)):
                self.hits.append((now, new, 'a file was renamed with a new ending added'))
            self._check(now)

    def _check(self, now):
        if now - self.last_alarm < COOLDOWN:
            return
        if len({p.lower() for t, p, w in self.hits}) >= TRIGGER:
            reasons = sorted({w for t, p, w in self.hits})
            self.last_alarm = now
            self.alarm(f'{len(self.hits)} of your files were changed in a way ransomware changes them, '
                       f'within {int(WINDOW)} seconds', reasons, [p for t, p, w in self.hits][:20])
            self.hits = []
        elif len(self.notes) >= NOTE_TRIGGER:
            self.last_alarm = now
            self.alarm(f'ransom notes appeared in {len(self.notes)} of your folders',
                       ['files telling you your files are encrypted were created'],
                       [p for t, p in self.notes.values()][:20])
            self.notes = {}


def personal_folders(home, onedrive=None, moved=()):
    """moved: where Windows says these folders are now (engine.personal_dirs)."""
    dirs = [os.path.join(home, x) for x in ('Documents', 'Desktop', 'Pictures', 'Music', 'Videos')] + list(moved)
    if onedrive:
        dirs += [os.path.join(onedrive, x) for x in ('Documents', 'Desktop', 'Pictures')]
    out, seen = [], set()
    for d in dirs:
        k = os.path.normcase(os.path.realpath(d))
        if os.path.isdir(d) and k not in seen:
            seen.add(k)
            out.append(d)
    return out
