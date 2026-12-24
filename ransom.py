# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ransomware burst detection for the folders people keep their own files in (Documents, Desktop, Pictures...).

Windows reports each changed file name (ReadDirectoryChangesW). For a document, picture or similar file that was
written, Ellis reads its first 4 KB and asks two questions: does it still start the way that kind of file must
(a .docx with PK, a .pdf with %PDF, a .jpg with FF D8 FF...), and does it look like random bytes (encrypted)? Once the
file has been left alone for a moment, it is also checked further in (filecheck.py), because some ransomware leaves the
start alone. Ellis also notices files renamed by adding a new ending (report.docx -> report.docx.locked), encrypted
copies that take the place of a file (report.docx.locked appears, report.docx is gone) and ransom notes appearing.

Many of those in a short time is what ransomware does and ordinary work does not: saving a document keeps its
format, unzipping makes new files whose contents match their names, and renaming photos keeps their endings.

Ransomware can also take its time. So files that were certainly damaged are counted over a whole day as well: those that
had been there for a day or more, and those whose original vanished as the encrypted copy appeared.

Not noticed: fewer than ten damaged files a day, small damage inside a film or a sound file (that looks random anyway),
text files (.txt, .csv...) replaced by encrypted data written out as letters and digits, kinds of file that are not
listed below, and damage from before Ellis or the PC was started again, since the count is kept in memory only.

This only warns. It never stops a program or changes a file: rollback needs saved earlier versions (see Rewind)."""
import base64
import os
import re
import threading
import time

import filecheck

WINDOW = 30.0                 # seconds of history the detector looks at
TRIGGER = 10                  # suspicious files within WINDOW that raise the alarm
NOTE_TRIGGER = 3              # ransom notes in different folders that raise the alarm on their own
SAMPLE = 4096                 # bytes read from each changed file
MAX_SAMPLES = 300             # files read per WINDOW at most, so a huge copy cannot keep the disk busy
COOLDOWN = 120.0              # seconds between two alarms
DAY = 24 * 3600.0             # the long look: damaged files are counted over a day...
SLOW_TRIGGER = 10             # ...and this many raise the alarm
TEXT_PER_FOLDER = 3           # of them, text files in one folder count at most: games keep scrambled saves as .json or .txt
SETTLED = 1.0                 # seconds a file must be left alone before it is checked further in
PAIR = 60.0                   # seconds between a file vanishing and its encrypted copy appearing, or the other way round
LATER_MAX = 3000              # files waiting to be checked further in

# What the start of each kind of file must look like. Several endings share a format.
MAGIC = {
    ('docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'zip', 'epub', 'vsdx', 'docm', 'xlsm', 'pptm', 'dotx', 'dotm', 'xltx', 'xltm',
     'potx', 'potm', 'ppsx', 'ppsm', 'xlsb'): (b'PK\x03\x04', b'PK\x05\x06'),
    ('doc', 'xls', 'ppt', 'msg', 'vsd', 'pub'): (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',),
    ('pdf',): (b'%PDF',),
    ('jpg', 'jpeg'): (b'\xff\xd8\xff',),
    ('png',): (b'\x89PNG\r\n\x1a\n',),
    ('gif',): (b'GIF87a', b'GIF89a'),
    ('bmp',): (b'BM',),
    ('mp3',): (b'ID3',),                                       # or an MPEG audio frame: checked below
    ('mp4', 'mov', 'm4a', 'heic', 'cr3'): (None,),             # a box name at offset 4: checked below
    ('webp',): (None,),                                        # RIFF, and WEBP at offset 8: checked below
    ('tif', 'tiff', 'dng', 'cr2', 'nef', 'arw'): (b'II*\x00', b'MM\x00*', b'II+\x00', b'MM\x00+'),
    ('raf',): (b'FUJIFILM',),
    ('orf',): (b'IIRO', b'IIRS', b'MMOR'),
    ('rw2',): (b'IIU\x00',),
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
CAMERA_RAW = {'dng', 'cr2', 'cr3', 'nef', 'arw', 'raf', 'orf', 'rw2'}    # 20 to 60 MB each: watched, not kept by Rewind
# Endings that the user's own tools add to a file they pack, encrypt, download or back up. What such a file holds may
# well look random, so it says nothing.
TOOL_ENDS = {'gz', 'br', 'zst', 'xz', 'bz2', 'lz4', 'lzma', 'lz', 'z', '7z', 'zip', 'rar', 'gpg', 'pgp', 'asc', 'sig', 'age', 'aes',
             'axx', 'cpt', 'kdbx', 'crdownload', 'part', 'partial', 'download', 'opdownload', 'tmp', '!ut', 'bc!', 'aria2', 'map', 'parquet'}
# Endings people and programs add to keep an earlier version. Such a rename is no sign by itself; the contents still count.
BACKUP_ENDS = {'bak', 'old', 'orig', 'original', 'backup', 'bkp', 'copy', 'save', 'saved', 'prev', 'previous', 'org', 'tmp'}
# More starts of files that are packed or made by programs, for new files whose name says nothing.
OTHER_STARTS = (b'\x1f\x8b', b'\x78\x01', b'\x78\x5e', b'\x78\x9c', b'\x78\xda', b'\xfd7zXZ\x00', b'\x28\xb5\x2f\xfd', b'BZh', b'\x04\x22\x4d\x18',
                b'MZ', b'\x7fELF', b'SQLite format 3', b'\x00asm', b'\xca\xfe\xba\xbe', b'\xff\x0a', b'\x00\x00\x00\x0cJXL ', b'BM', b'PAR1',
                b'FLV\x01', b'\x30\x26\xb2\x75', b'\x00\x00\x01\xba', b'\x00\x00\x01\xb3', b'G@')
NOTE_RX = re.compile(r'(readme|read_me|read-me|decrypt|restore|recover|how[_ -]?to|help|instructions?|ransom|'
                     r'unlock|your[_ -]?files|!!!)[^\\/]{0,40}\.(txt|html?|hta|rtf|url)$', re.I)
NOTE_WORDS = (b'encrypted', b'decrypt', b'bitcoin', b'ransom', b'.onion', b'tor browser', b'private key', b'recover your')


entropy = filecheck.entropy
_B64 = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_='
_HEX = b'0123456789abcdefABCDEF'


def written_out(head):
    """Random bytes written out as letters and digits (base64 or hex), as simple encryptors do? Such a file looks like
    text to entropy(). Contents that are only packed that way, a picture for example, are not."""
    b = head.translate(None, b'\r\n')
    if len(b) < 1024 or b.translate(None, _B64):
        return False
    try:
        if b.translate(None, _HEX):
            b = b.translate(bytes.maketrans(b'-_', b'+/'), b'=')
            raw = base64.b64decode(b[:len(b) // 4 * 4])
        else:
            raw = bytes.fromhex(b[:len(b) // 2 * 2].decode('ascii'))
    except ValueError:
        return False
    return entropy(raw) > 7.2 and not known_start(raw) and not raw.startswith(OTHER_STARTS)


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


def original_of(path):
    """photo.jpg for photo.jpg.locked or photo.jpg.[id-12].crypt: the personal file a new ending was added to, or ''."""
    d, b = os.path.split(path)
    if ext_of(b) in PERSONAL_EXTS or ext_of(b) in TOOL_ENDS:
        return ''
    for i in range(len(b) - 1, 0, -1):
        if b[i] in '._-' and ext_of(b[:i]) in PERSONAL_EXTS:
            return os.path.join(d, b[:i]) if added_ending(b[:i], b) else ''
    return ''


def looks_encrypted(path, head, kind=None):
    """Why a personal file that was just written looks encrypted, or '' if it doesn't."""
    e = kind or ext_of(path)
    if e in MAGIC_OF and len(head) >= 16:
        want = MAGIC_OF[e]
        ok = known_start(head) or any(m and head.startswith(m) for m in want) or (e == 'mp3' and mpeg_frame(head))
        if not ok and (entropy(head) > 7.2 or written_out(head)):
            return f'a .{e} file no longer looks like one and its contents look encrypted'
    elif e in TEXT_EXTS and len(head) >= 256:
        printable = sum(1 for x in head if 32 <= x < 127 or x in (9, 10, 13)) / len(head)
        named = ext_of(os.path.basename(path)[:-len(e) - 1]) in MAGIC_OF and known_start(head)       # a whole photo.jpg.txt
        if printable < 0.6 and entropy(head) > 7.2 and not named and not head.startswith((b'\xef\xbb\xbf', b'\xff\xfe', b'\xfe\xff')):
            return f'a .{e} text file now holds random-looking bytes'
    return ''


def damage(path, kind=None, read=None):
    """Why this file looks encrypted, at its start or further in, or ''. Opens the file: not for one that is only in
    the cloud."""
    kind = kind or ext_of(path)
    why = looks_encrypted(path, (read or read_head)(path) or b'', kind)
    if why:
        return why
    f = open_shared(path)
    if f is None:
        return ''
    with f:
        why = filecheck.broken(kind, f)
    return f'a .{kind} file still starts like one, but {why}' if why else ''


def added_ending(old, new):
    """True when a personal file was renamed by adding a new ending: photo.jpg -> photo.jpg.wncry."""
    if not new.lower().startswith(old.lower()) or len(new) <= len(old):
        return False
    extra = new[len(old):]
    return ext_of(old) in PERSONAL_EXTS and re.fullmatch(r'[._-][A-Za-z0-9._\[\]{}@-]{1,40}', extra) is not None


def keeps_a_version(old, new):
    """Does the added ending only say that this is an earlier version, a numbered copy or another ordinary kind of file:
    photo.jpg_original (ExifTool), photo.jpg_1, photo.jpg.bak.2, photo.jpg.jpg? What the file holds is still looked at."""
    if ext_of(new) in BACKUP_ENDS or ext_of(new) in PERSONAL_EXTS:
        return True
    return all(x in BACKUP_ENDS or x.isdigit() for x in re.split(r'[._-]+', new[len(old):].lower()) if x)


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


def open_shared(path):
    """The file open for reading without getting in anyone's way (see read_head), or None."""
    try:
        if os.name != 'nt':
            return open(path, 'rb')
        import ctypes
        import msvcrt
        from ctypes import wintypes
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.HANDLE]
        h = k.CreateFileW(path, 0x80000000, 0x7, None, 3, 0, None)
        if not h or h == wintypes.HANDLE(-1).value:
            return None
        return os.fdopen(msvcrt.open_osfhandle(h, os.O_RDONLY), 'rb')
    except OSError:
        return None


class Detector:
    """Fed file events by the watcher; calls alarm(summary, examples) when a burst looks like ransomware, or when many
    files were damaged over a day. look_inside() is to be called every few seconds. Pure Python and clock-injectable, so it
    is tested in a throwaway folder."""

    def __init__(self, alarm, clock=time.monotonic, read=None):
        self.alarm, self.clock = alarm, clock
        self.read = read or self._read
        self.hits = []                      # (time, path, reason)
        self.notes = {}                     # folder -> (time, path)
        self.samples = []                   # times files were read
        self.last_alarm = -1e9
        self.damaged = {}                   # path -> (time, path, reason): certain damage, kept for a day
        self.later = {}                     # path -> when it last changed: to be checked further in
        self.gone = {}                      # path -> (time, path): personal files that were deleted or renamed
        self.fresh = {}                     # path -> (time, path): new files whose name says nothing
        self.copies = {}                    # photo.jpg -> (time, photo.jpg.locked), while photo.jpg is still there
        self.back = {}                      # path -> (time, path, itself): written again after it, or one of its kind, vanished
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
        for box, keep in ((self.gone, PAIR), (self.fresh, PAIR), (self.copies, PAIR), (self.back, PAIR), (self.damaged, DAY)):
            while box:                                          # oldest first
                k = next(iter(box))
                if now - box[k][0] <= keep and len(box) <= LATER_MAX:
                    break
                del box[k]

    @staticmethod
    def _put(box, path, row):
        box.pop(path.lower(), None)                             # so that the newest is last
        box[path.lower()] = row

    @staticmethod
    def _old(path):
        """Had this file been there for a day or more? A copy, download or unpacked file is new, however odd it is."""
        try:
            st = os.stat(path)
        except OSError:
            return False
        return time.time() - getattr(st, 'st_birthtime', st.st_ctime) > DAY

    def _was_there(self, path):
        """An old file, or one that was put in the place of a file that had been there."""
        k = path.lower()
        return k in self.gone or k in self.back and self.back[k][2] or self._old(path)

    def _damaged(self, now, path, why, certain):
        self.hits.append((now, path, why))
        if certain:
            self._put(self.damaged, path, (now, path, why))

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
            elif ext_of(path) in PERSONAL_EXTS or original_of(path).lower() in self.gone:
                self._returned(now, path)
                self._start(now, path)
            elif original_of(path):
                self._put(self.copies, original_of(path), (now, path))
            elif ext_of(path) not in TOOL_ENDS and not name.startswith('~'):
                self._put(self.fresh, path, (now, path))
            self._check(now)

    def _returned(self, now, path):
        """A file that is written again did not vanish. A program that keeps the last few of its files (a game its saves,
        each with a picture) deletes the oldest and writes a new one: then one of the same kind has come for it."""
        k = path.lower()
        if k in self.back or not self.gone:
            return
        was = k if k in self.gone else next((g for g in self.gone if ext_of(g) == ext_of(k) and
                                             os.path.dirname(g) == os.path.dirname(k)), None)
        if was and (was == k or not looks_encrypted(path, self.read(path))):
            del self.gone[was]
            self._put(self.back, path, (now, path, was == k))

    def _start(self, now, path):
        first = original_of(path)
        why = ''
        if len(self.samples) < MAX_SAMPLES:
            self.samples.append(now)
            why = looks_encrypted(path, self.read(path), ext_of(first) if first else None)
        if why:
            self._damaged(now, path, why, bool(first) or self._was_there(path))
            self.later.pop(path, None)
        elif len(self.later) < LATER_MAX:
            self.later[path] = now

    def removed(self, path):
        """A file was deleted or moved away."""
        now = self.clock()
        with self.lock:
            self._prune(now)
            self.fresh.pop(path.lower(), None)
            self.later.pop(path, None)
            if ext_of(path) in PERSONAL_EXTS:
                self._left(now, path)
                self._check(now)

    def _left(self, now, path):
        """A personal file is no longer there under its name."""
        self.back.pop(path.lower(), None)
        self._put(self.gone, path, (now, path))
        copy = self.copies.pop(path.lower(), None)
        if copy:                                                # the original went once its copy was ready
            self._start(now, copy[1])

    def look_inside(self, seconds=0.5):
        """Checks what has been left alone for a moment: files further in, and new files that may be the encrypted copy
        of one that vanished. Stops after `seconds`; the rest waits for the next call."""
        end = time.monotonic() + seconds
        now = self.clock()
        with self.lock:
            self._prune(now)
            files = [p for p, t in self.later.items() if now - t >= SETTLED]
        for p in files:
            if time.monotonic() > end:
                break
            why = self._inside(p)
            with self.lock:
                if self.later.get(p, now) + SETTLED > now:
                    continue                                    # changed again in the meantime
                del self.later[p]
                if why:
                    self._damaged(now, p, why, True)
        self._pairs(now, end)
        with self.lock:
            self._check(now)

    def _inside(self, path):
        first = original_of(path)
        try:
            if getattr(os.stat(path), 'st_file_attributes', 0) & OFFLINE or not (first or self._was_there(path)):
                return ''
        except OSError:
            return ''
        return damage(path, ext_of(first or path), self.read)   # the start again: the first look can come while it is written

    def _pairs(self, now, end):
        """A new file full of random bytes, with a name that says nothing, in the folder a picture or document just
        vanished from. One new file for each that vanished. Text files do not count: programs often replace their own."""
        with self.lock:
            fresh = [p for t, p in self.fresh.values() if now - t >= SETTLED] if self.gone else []
            fixed = {}                                          # folder -> vanished files of a fixed format
            for k in self.gone if fresh else ():
                if ext_of(k) in MAGIC_OF:
                    fixed.setdefault(os.path.dirname(k), []).append(k)
        for p in fresh:
            if time.monotonic() > end:
                return
            with self.lock:
                was = next((k for k in fixed.get(os.path.dirname(p).lower(), ()) if k in self.gone), '')
            head = self.read(p) if was else b''
            if not head:
                continue
            with self.lock:
                self.fresh.pop(p.lower(), None)
                if len(head) >= 1024 and (entropy(head) > 7.8 and not known_start(head) and not head.startswith(OTHER_STARTS)
                                          or written_out(head)) and self.gone.pop(was, None):
                    self._damaged(now, p, 'a file vanished and a new one full of random-looking bytes took its place', True)

    def renamed(self, old, new):
        now = self.clock()
        with self.lock:
            self._prune(now)
            self.later.pop(old, None)
            if ext_of(old) in PERSONAL_EXTS:
                self._left(now, old)
            was, name = os.path.basename(old), os.path.basename(new)
            if added_ending(was, name) and not keeps_a_version(was, name):
                self.hits.append((now, new, 'a file was renamed with a new ending added'))
            self._check(now)

    def _check(self, now):
        if now - self.last_alarm < COOLDOWN:
            return
        files = {p.lower(): p for t, p, w in self.hits}         # (one file can be reported several times)
        if len(files) >= TRIGGER:
            reasons = sorted({w for t, p, w in self.hits})
            self.last_alarm = now
            self.alarm(f'{len(files)} of your files were changed in a way ransomware changes them, '
                       f'within {int(WINDOW)} seconds', reasons, list(files.values())[:20])
            self.hits, self.damaged = [], {}
        elif self._slow() >= SLOW_TRIGGER:
            rows = list(self.damaged.values())
            self.last_alarm = now
            span = now - rows[0][0]
            ago = f'{span / 3600:.0f} hours' if span >= 5400 else f'{max(2, round(span / 60))} minutes'
            self.alarm(f'{len(rows)} of your files were damaged in a way ransomware damages them, little by little over {ago}',
                       sorted({w for t, p, w in rows}) + [f'the first one Ellis noticed was about {ago} ago (to put files back '
                                                          'with Rewind, go back further than that)'],
                       [p for t, p, w in rows][-20:])
            self.hits, self.damaged = [], {}
        elif len(self.notes) >= NOTE_TRIGGER:
            self.last_alarm = now
            self.alarm(f'ransom notes appeared in {len(self.notes)} of your folders',
                       ['files telling you your files are encrypted were created'],
                       [p for t, p in self.notes.values()][:20])
            self.notes = {}

    def _slow(self):
        n, texts = 0, {}
        for t, p, w in self.damaged.values():
            if ext_of(original_of(p) or p) in TEXT_EXTS:
                d = os.path.dirname(p).lower()
                texts[d] = texts.get(d, 0) + 1
            else:
                n += 1
        return n + sum(min(x, TEXT_PER_FOLDER) for x in texts.values())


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
