# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Five kinds of file that can carry other files and were not looked inside: hard disk images (.vhd of both kinds
and .vhdx), tar archives in the old format without the "ustar" mark, objects embedded in RTF documents, and e-mail
files (.eml) with attachments. A script hidden in one was rated Low and nothing said it had not been opened.

Every fixture is built here, in a temporary folder, from harmless text and bytes; nothing is run or mounted, and the
only addresses are under the reserved .invalid name. The disk images are a few sectors written by hand."""
import email.message
import io
import os
import random
import struct
import time
import unittest
import uuid
import zipfile

from tests import _env
import engine as E

BAD = 'vssadmin delete shadows /all /quiet\r\nSet-MpPreference -DisableRealtimeMonitoring $true\r\n'
GOOD = b'Minutes of the allotment society, spring meeting.\r\n'
OPTS = {'defender': False, 'online': False}
RISKY = ('medium', 'high', 'critical')


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return path


def scan(path):
    return list(E.scan_files([path], OPTS, total=1))[0]


def why(r):
    return ' | '.join(t for _, t, _ in r['reasons'])


def pad(b, n):
    return bytes(b) + b'\x00' * (-len(b) % n)


# ----------------------------------------------------------------------------- file systems, a few sectors each
def _short(name, k):
    base, _, ext = name.rpartition('.') if '.' in name else (name, '', '')
    plain = name == name.upper() and len(base) <= 8 and len(ext) <= 3 and ' ' not in name
    if not plain:
        base = (base.upper().replace(' ', '')[:6] + '~' + str(k))[:8]
    return (base.upper().ljust(8) + ext.upper()[:3].ljust(3)).encode('latin1'), plain


def _fat_entries(name, k, attr, cluster, size, bad_sum=False):
    short, plain = _short(name, k)
    out = b''
    if not plain:
        s = 0
        for c in short:
            s = (((s & 1) << 7) + (s >> 1) + c) & 0xff
        if bad_sum:
            s ^= 0x5a
        chars = name + '\x00'
        chars += '\uffff' * (-len(chars) % 13)
        pieces = [chars[i:i + 13].encode('utf-16-le') for i in range(0, len(chars), 13)]
        for n in range(len(pieces), 0, -1):
            p = pieces[n - 1]
            e = bytearray(32)
            e[0] = n | (0x40 if n == len(pieces) else 0)
            e[1:11], e[11], e[13], e[14:26], e[28:32] = p[0:10], 0x0f, s, p[10:22], p[22:26]
            out += bytes(e)
    e = bytearray(32)
    e[0:11], e[11] = short, attr
    struct.pack_into('<H', e, 26, cluster)
    struct.pack_into('<I', e, 28, size)
    return out + bytes(e)


def fat_volume(files, hidden=(), bad_sum=()):
    """A FAT12 volume of 256 sectors. files: {'name' or 'folder/name': bytes}."""
    boot = bytearray(512)
    boot[0:3], boot[3:11] = b'\xeb\x3c\x90', b'MSDOS5.0'
    struct.pack_into('<HBHBHHBH', boot, 11, 512, 1, 1, 1, 32, 256, 0xf8, 1)
    boot[510:512] = b'\x55\xaa'
    fat, data, nxt = bytearray(512), bytearray(252 * 512), [2]

    def set12(c, v):
        o = c + c // 2
        cur = struct.unpack_from('<H', fat, o)[0]
        cur = (cur & 0x000f) | (v << 4) if c & 1 else (cur & 0xf000) | v
        struct.pack_into('<H', fat, o, cur)

    def store(b):
        n = max(1, (len(b) + 511) // 512)
        first = nxt[0]
        for c in range(first, first + n):
            set12(c, c + 1 if c + 1 < first + n else 0xfff)
        data[(first - 2) * 512:(first - 2) * 512 + len(b)] = b
        nxt[0] += n
        return first
    set12(0, 0xff8)
    set12(1, 0xfff)
    root, folders, k = b'', {}, 0
    for name, body in files.items():
        k += 1
        attr = 0x22 if name in hidden else 0x20
        folder, _, leaf = name.rpartition('/')
        ent = _fat_entries(leaf, k, attr, store(body) if body else 0, len(body), name in bad_sum)
        if folder:
            folders[folder] = folders.get(folder, b'') + ent
        else:
            root += ent
    for folder, ents in folders.items():
        dot = bytearray(_fat_entries('X', 0, 0x10, 0, 0))
        dot[0:11] = b'.          '
        k += 1
        root += _fat_entries(folder, k, 0x10, store(bytes(dot) + ents), 0)
    assert len(root) <= 1024
    return bytes(boot) + bytes(fat) + pad(root, 1024) + bytes(data)


def exfat_volume(files):
    """An exFAT volume with 512-byte clusters. The last file is stored in two pieces, linked through the table."""
    boot = bytearray(512)
    boot[0:3], boot[3:11] = b'\xeb\x76\x90', b'EXFAT   '
    struct.pack_into('<Q', boot, 72, 16 + 64)
    struct.pack_into('<IIIII', boot, 80, 8, 1, 16, 64, 2)
    boot[108], boot[109], boot[110] = 9, 0, 1
    boot[510:512] = b'\x55\xaa'
    fat, heap, nxt, root = bytearray(512), bytearray(64 * 512), 3, b''
    struct.pack_into('<III', fat, 0, 0xfffffff8, 0xffffffff, 0xffffffff)
    names = list(files)
    for name in names:
        body = files[name]
        n = max(1, (len(body) + 511) // 512)
        split = name == names[-1] and n >= 2
        if split:
            clusters = [nxt] + list(range(nxt + 2, nxt + 1 + n))       # a gap after the first piece
        else:
            clusters = list(range(nxt, nxt + n))
        nxt = clusters[-1] + 1
        for i, c in enumerate(clusters):
            heap[(c - 2) * 512:(c - 1) * 512] = pad(body[i * 512:(i + 1) * 512], 512)
            if split:
                struct.pack_into('<I', fat, 4 * c, clusters[i + 1] if i + 1 < n else 0xffffffff)
        f, s, nm = bytearray(32), bytearray(32), bytearray(32)
        f[0], f[1] = 0x85, 2
        struct.pack_into('<H', f, 4, 0x20)
        s[0], s[1], s[3] = 0xc0, 1 if split else 3, len(name)
        struct.pack_into('<Q', s, 8, len(body))
        struct.pack_into('<IQ', s, 20, clusters[0], len(body))
        nm[0] = 0xc1
        nm[2:2 + 2 * len(name)] = name.encode('utf-16-le')
        root += bytes(f + s + nm)
    assert len(root) <= 512 and all(len(n) <= 15 for n in names)
    heap[0:len(root)] = root
    return bytes(boot) + bytes(7 * 512) + bytes(fat) + bytes(7 * 512) + bytes(heap)


def _ntfs_attr(typ, content=None, runs=None, real=0, flags=0):
    if runs is None:
        body = pad(content, 8)
        return struct.pack('<IIBBHHHIHH', typ, 24 + len(body), 0, 0, 24, flags, 0, len(content), 24, 0) + body
    body = pad(runs + b'\x00', 8)
    alloc = (real + 511) // 512 * 512
    return struct.pack('<IIBBHHHQQHHIQQQ', typ, 64 + len(body), 1, 0, 64, flags, 0, 0, max(alloc // 512 - 1, 0),
                       64, 0, 0, alloc, real, real) + body


def _ntfs_name(parent, name):
    return struct.pack('<Q', parent | 1 << 48) + bytes(56) + bytes([len(name), 3]) + name.encode('utf-16-le')


def _ntfs_record(n, flags, attrs):
    rec = bytearray(1024)
    rec[0:4] = b'FILE'
    body = b''.join(attrs) + b'\xff\xff\xff\xff\x00\x00\x00\x00'
    struct.pack_into('<HH', rec, 4, 48, 3)
    struct.pack_into('<HHHHII', rec, 16, 1, 1, 56, flags, 56 + len(body), 1024)
    struct.pack_into('<I', rec, 44, n)
    rec[56:56 + len(body)] = body
    assert 56 + len(body) <= 510
    rec[48:54] = b'\x07\x00' + rec[510:512] + rec[1022:1024]         # the two bytes each sector ends with move here
    rec[510:512] = rec[1022:1024] = b'\x07\x00'
    return bytes(rec)


def ntfs_volume(files, packed=()):
    """An NTFS volume: 512-byte clusters, a file table of 24 records at cluster 4, file contents after it. Small
    files live inside their record, as on a real disk; larger ones get clusters of their own."""
    boot = bytearray(512)
    boot[3:11] = b'NTFS    '
    struct.pack_into('<HB', boot, 11, 512, 1)
    struct.pack_into('<QQQ', boot, 40, 256, 4, 128)
    boot[64], boot[68], boot[510:512] = 0xf6, 0xf6, b'\x55\xaa'
    img = bytearray(256 * 512)
    img[0:512] = boot
    recs = {0: _ntfs_record(0, 1, [_ntfs_attr(0x30, _ntfs_name(5, '$MFT')),
                                   _ntfs_attr(0x80, runs=b'\x11\x30\x04', real=24 * 1024)]),
            5: _ntfs_record(5, 3, [_ntfs_attr(0x30, _ntfs_name(5, '.'))]),
            16: _ntfs_record(16, 3, [_ntfs_attr(0x30, _ntfs_name(5, 'docs'))])}
    n, cluster = 17, 60
    for name, body in files.items():
        folder, _, leaf = name.rpartition('/')
        if len(body) <= 200 and name not in packed:
            data = _ntfs_attr(0x80, body)
        else:
            count = (len(body) + 511) // 512
            data = _ntfs_attr(0x80, runs=bytes([0x11, count, cluster]), real=len(body), flags=1 if name in packed else 0)
            img[cluster * 512:cluster * 512 + len(body)] = body
            cluster += count
        recs[n] = _ntfs_record(n, 1, [_ntfs_attr(0x10, bytes(48)), _ntfs_attr(0x30, _ntfs_name(16 if folder else 5, leaf)), data])
        n += 1
    assert n <= 24 and cluster < 128
    for k, rec in recs.items():
        img[4 * 512 + k * 1024:4 * 512 + (k + 1) * 1024] = rec
    return bytes(img)


# ----------------------------------------------------------------------------- partition tables and image formats
def mbr(volume, kind=0x01):
    """A disk with one partition that starts at sector 8."""
    s = bytearray(512)
    s[0:4] = b'\x33\xc0\x8e\xd0'
    s[446 + 4] = kind
    struct.pack_into('<II', s, 446 + 8, 8, len(volume) // 512)
    s[510:512] = b'\x55\xaa'
    return bytes(s) + bytes(7 * 512) + volume


def gpt(volume):
    s = bytearray(mbr(b'', 0xee)[:512])
    head = bytearray(512)
    head[0:8] = b'EFI PART'
    struct.pack_into('<Q', head, 72, 2)
    struct.pack_into('<II', head, 80, 4, 128)
    ent = bytearray(512)
    ent[0:16] = uuid.UUID('ebd0a0a2-b9e5-4433-87c0-68b6b72699c7').bytes_le
    ent[16:32] = uuid.UUID(int=7).bytes_le
    struct.pack_into('<QQ', ent, 32, 8, 8 + len(volume) // 512 - 1)
    return bytes(s) + bytes(head) + bytes(ent) + bytes(5 * 512) + volume + bytes(512)


def _footer(size, kind):
    f = bytearray(512)
    f[0:8] = b'conectix'
    struct.pack_into('>IIQ', f, 8, 2, 0x00010000, 0xffffffffffffffff if kind == 2 else 512)
    f[28:32], f[36:40] = b'test', b'Wi2k'
    struct.pack_into('>QQ', f, 40, size, size)
    struct.pack_into('>I', f, 60, kind)
    struct.pack_into('>I', f, 64, ~sum(f) & 0xffffffff)
    return bytes(f)


def vhd_fixed(disk):
    return disk + _footer(len(disk), 2)


def vhd_dynamic(disk, block=65536, kind=3):
    disk = pad(disk, block)
    n = len(disk) // block
    head = bytearray(1024)
    head[0:8] = b'cxsparse'
    struct.pack_into('>QQIII', head, 8, 0xffffffffffffffff, 1536, 0x00010000, n, block)
    table, body, at = b'', b'', 1536 + 512
    for i in range(n):
        piece = disk[i * block:(i + 1) * block]
        if piece.strip(b'\x00'):
            table += struct.pack('>I', at // 512)
            body += b'\xff' * 512 + piece
            at += 512 + block
        else:
            table += b'\xff\xff\xff\xff'                # an empty stretch of the disk takes no room in the file
    foot = _footer(len(disk), kind)
    return foot + bytes(head) + pad(table, 512) + body + foot


def vhdx(disk, log=False):
    MB = 1 << 20
    disk = pad(disk, 4096)
    f = bytearray(3 * MB + len(disk))
    f[0:8] = b'vhdxfile'
    for at, seq in ((0x10000, 1), (0x20000, 2)):
        f[at:at + 4] = b'head'
        struct.pack_into('<Q', f, at + 8, seq)
        if log:
            f[at + 48:at + 64] = uuid.UUID(int=9).bytes_le
    for at in (0x30000, 0x40000):
        f[at:at + 4] = b'regi'
        struct.pack_into('<I', f, at + 8, 2)
        f[at + 16:at + 32] = uuid.UUID('2dc27766-f623-4200-9d64-115e9bfd4a08').bytes_le
        struct.pack_into('<QII', f, at + 32, 2 * MB, MB, 1)
        f[at + 48:at + 64] = uuid.UUID('8b7ca206-4790-4b9a-b8fe-575f050f886e').bytes_le
        struct.pack_into('<QII', f, at + 64, MB, MB, 1)
    items = (('caa16737-fa36-4d43-b3b6-33f0aa44e76b', struct.pack('<II', MB, 0)),
             ('2fa54224-cd1b-4876-b211-5dbed83bf4b8', struct.pack('<Q', MB)),
             ('8141bf1d-a96f-4709-ba47-f233a8faab5f', struct.pack('<I', 512)),
             ('cda348c7-445d-4471-9cc9-e9885251c556', struct.pack('<I', 4096)))
    f[MB:MB + 8] = b'metadata'
    struct.pack_into('<H', f, MB + 10, len(items))
    at = 0x10000
    for k, (guid, value) in enumerate(items):
        e = MB + 32 + 32 * k
        f[e:e + 16] = uuid.UUID(guid).bytes_le
        struct.pack_into('<III', f, e + 16, at, len(value), 0x20000000)
        f[MB + at:MB + at + len(value)] = value
        at += 8
    struct.pack_into('<Q', f, 2 * MB, (3 << 20) | 6)                 # block 0: all there, 3 MB into the file
    f[3 * MB:3 * MB + len(disk)] = disk
    return bytes(f)


# ----------------------------------------------------------------------------- the other three containers
def tar_v7(files):
    out = b''
    for name, body in files.items():
        h = bytearray(512)
        h[0:len(name)] = name.encode()
        h[100:108], h[108:116], h[116:124] = b'0000644\x00', b'0000000\x00', b'0000000\x00'
        h[124:136] = b'%011o\x00' % len(body)
        h[136:148] = b'%011o\x00' % 1700000000
        h[148:156] = b' ' * 8
        h[156] = 0x30
        h[148:156] = b'%06o\x00 ' % sum(h)
        out += bytes(h) + pad(body, 512)
    return out + bytes(1024)


def ole_package(filename, body):
    """The "Package" object Word stores when a file is dragged into a document."""
    native = (b'\x02\x00' + filename.encode() + b'\x00' + b'C:\\fakepath\\' + filename.encode() + b'\x00'
              + b'\x00\x00\x03\x00' + struct.pack('<I', len(filename) + 13) + b'C:\\fakepath\\' + filename.encode() + b'\x00'
              + struct.pack('<I', len(body)) + body)
    return (struct.pack('<III', 0x0501, 2, 8) + b'Package\x00' + bytes(8) + struct.pack('<I', len(native)) + native)


def rtf(obj, broken_up=False):
    hx = obj.hex()
    if broken_up:                                # what Word still reads: split lines, mixed case, groups it skips
        hx = '\r\n'.join(hx[i:i + 61] for i in range(0, len(hx), 61))
        hx = hx[:40].upper() + '{\\*\\ignoreme 0102}' + hx[40:300] + ' \\par \t' + hx[300:]
    return ('{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Calibri;}}\\f0 Please open the attached note.\\par\r\n'
            '{\\object\\objemb\\objw1000\\objh500{\\*\\objclass Package}{\\*\\objdata ' + hx + '}}\\par }').encode()


def eml(attachments, nested=None):
    m = email.message.EmailMessage()
    m['From'], m['To'], m['Subject'] = 'a@example.invalid', 'b@example.invalid', 'Your invoice'
    m.set_content('Please see the attachment.\n')
    for name, body, cte in attachments:
        m.add_attachment(body, maintype='application', subtype='octet-stream', filename=name, cte=cte)
    if nested is not None:
        m.add_attachment(nested)
    return m.as_bytes()


def zip_bytes(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for n, d in entries:
            z.writestr(n, d)
    return b.getvalue()


BAD_FILES = {'README.TXT': GOOD, 'run.bat': BAD.encode()}
GOOD_FILES = {'README.TXT': GOOD, 'Meeting notes.txt': GOOD * 3}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('containers')
        self.in_zip = scan(write(os.path.join(self.d, 'plain.zip'), zip_bytes([('run.bat', BAD)])))
        self.assertIn(self.in_zip['level'], RISKY)

    def found(self, name, data, member='run.bat'):
        """The script inside is found and the file is rated at least as it would be as a zip."""
        r = scan(write(os.path.join(self.d, name), data))
        self.assertIn(f'contains "{member}"', why(r), name)
        self.assertGreaterEqual(E.LEVELS.index(r['level']), E.LEVELS.index(self.in_zip['level']), (name, why(r)))
        return r

    def clean(self, name, data):
        r = scan(write(os.path.join(self.d, name), data))
        self.assertEqual(r['level'], 'low', (name, why(r)))
        self.assertFalse(r.get('incomplete'), (name, why(r)))
        return r


class DiskImages(Base):
    def test_fixed_vhd_is_opened(self):
        r = self.found('fixed.vhd', vhd_fixed(mbr(fat_volume(BAD_FILES))))
        self.assertEqual(r['kind'], 'disk')
        self.clean('fixed-ok.vhd', vhd_fixed(mbr(fat_volume(GOOD_FILES))))

    def test_fixed_vhd_without_a_partition_table_is_opened(self):
        self.found('floppy.vhd', vhd_fixed(fat_volume(BAD_FILES)))

    def test_dynamic_vhd_is_opened(self):
        self.found('dynamic.vhd', vhd_dynamic(mbr(fat_volume(BAD_FILES))))
        self.clean('dynamic-ok.vhd', vhd_dynamic(mbr(fat_volume(GOOD_FILES))))

    def test_vhdx_is_opened(self):
        self.found('disk.vhdx', vhdx(mbr(fat_volume(BAD_FILES))))
        self.clean('disk-ok.vhdx', vhdx(gpt(fat_volume(GOOD_FILES))))

    def test_gpt_partition_table_is_followed(self):
        self.found('gpt.vhd', vhd_fixed(gpt(fat_volume(BAD_FILES))))

    def test_file_in_a_folder_with_a_long_name_is_opened(self):
        files = {'README.TXT': GOOD, 'Scanned documents/Invoice March 2026.bat': BAD.encode()}
        self.found('folder.vhd', vhd_fixed(mbr(fat_volume(files))), 'Scanned documents/Invoice March 2026.bat')

    def test_the_name_windows_would_show_is_the_one_used(self):
        """A long name whose check value is wrong is ignored by Windows, which then shows the short name."""
        r = scan(write(os.path.join(self.d, 'twoname.vhd'),
                       vhd_fixed(mbr(fat_volume({'holiday picture.bat': BAD.encode()}, bad_sum=('holiday picture.bat',))))))
        self.assertIn('contains "HOLIDA~1.BAT"', why(r))

    def test_exfat_volume_is_opened(self):
        files = {'readme.txt': GOOD, 'run.bat': BAD.encode(), 'big.cmd': (BAD * 20).encode()}
        r = self.found('exfat.vhd', vhd_fixed(mbr(exfat_volume(files), 0x07)))
        self.assertIn('big.cmd', ' '.join(m['name'] for m in r['members']))
        self.clean('exfat-ok.vhdx', vhdx(mbr(exfat_volume({'readme.txt': GOOD, 'notes.txt': GOOD * 30}), 0x07)))

    def test_ntfs_volume_is_opened(self):
        small = self.found('ntfs.vhd', vhd_fixed(mbr(ntfs_volume({'readme.txt': GOOD, 'run.bat': BAD.encode()}), 0x07)))
        self.assertFalse(small.get('incomplete'), why(small))
        self.found('ntfs-big.vhdx', vhdx(mbr(ntfs_volume({'docs/setup.cmd': (BAD * 20).encode()}), 0x07)), 'docs/setup.cmd')
        self.clean('ntfs-ok.vhd', vhd_dynamic(mbr(ntfs_volume({'readme.txt': GOOD, 'docs/long.txt': GOOD * 30}), 0x07)))

    def test_ntfs_file_stored_compressed_is_said_to_be_unread(self):
        r = scan(write(os.path.join(self.d, 'packed.vhd'),
                       vhd_fixed(mbr(ntfs_volume({'run.bat': (BAD * 20).encode()}, packed=('run.bat',)), 0x07))))
        self.assertTrue(r.get('incomplete'), why(r))
        self.assertIn('could not open "run.bat"', why(r))

    def test_a_disk_image_ellis_cannot_read_is_never_no_threats_found(self):
        unknown = bytearray(64 * 512)
        unknown[0:16] = b'\xebXsome other fs!!'
        for name, data in (('other.vhd', vhd_fixed(mbr(bytes(unknown), 0x83))), ('other.vhdx', vhdx(mbr(bytes(unknown), 0x83))),
                           ('blank.vhd', vhd_fixed(bytes(64 * 512))), ('locked.vhd', vhd_fixed(mbr(b'\xebX\x90-FVE-FS-' + bytes(8000), 0x07))),
                           ('child.vhd', vhd_dynamic(mbr(fat_volume(GOOD_FILES)), kind=4)),
                           ('dirty.vhdx', vhdx(mbr(fat_volume(GOOD_FILES)), log=True))):
            r = scan(write(os.path.join(self.d, name), data))
            self.assertTrue(r.get('incomplete'), (name, why(r)))
            self.assertEqual(r['verdict'], 'Could not fully scan', name)

    def test_a_disk_image_inside_a_zip_is_opened(self):
        r = scan(write(os.path.join(self.d, 'wrapped.zip'), zip_bytes([('backup.vhd', vhd_fixed(mbr(fat_volume(BAD_FILES))))])))
        self.assertIn(r['level'], RISKY, why(r))
        self.assertIn('backup.vhd', why(r))

    def test_a_disk_image_that_starts_like_a_zip_is_still_opened(self):
        disk = bytearray(mbr(fat_volume(BAD_FILES)))
        disk[0:4] = b'PK\x03\x04'
        r = scan(write(os.path.join(self.d, 'dressed.vhd'), vhd_fixed(bytes(disk))))
        self.assertIn('contains "run.bat"', why(r))

    def test_hidden_program_and_shortcut_layout_are_reported_as_for_an_iso(self):
        lnk = b'L\x00\x00\x00\x01\x14\x02\x00' + b'\x00' * 68 + 'C:\\Windows\\System32\\cmd.exe'.encode('utf-16-le')
        r = scan(write(os.path.join(self.d, 'layout.vhd'),
                       vhd_fixed(mbr(fat_volume({'Invoice.lnk': lnk, 'run.bat': BAD.encode()}, hidden=('run.bat',))))))
        self.assertIn('hidden files (run.bat)', why(r))
        self.assertIn('shortcut plus programs/scripts', why(r))


class OldTar(Base):
    def test_tar_without_the_ustar_mark_is_opened(self):
        r = self.found('old.tar', tar_v7({'docs/readme.txt': GOOD, 'run.bat': BAD.encode()}))
        self.assertEqual(r['kind'], 'tar')
        self.clean('old-ok.tar', tar_v7({'docs/readme.txt': GOOD, 'notes.txt': GOOD}))

    def test_it_is_opened_under_any_name_and_when_compressed(self):
        import gzip
        self.found('backup.dat', tar_v7({'run.bat': BAD.encode()}))
        r = scan(write(os.path.join(self.d, 'old.tar.gz'), gzip.compress(tar_v7({'run.bat': BAD.encode()}))))
        self.assertIn('run.bat', why(r))
        self.assertIn(r['level'], RISKY, why(r))

    def test_ordinary_files_are_not_taken_for_a_tar(self):
        for body in (GOOD * 20, bytes(2048), b'name' + bytes(144) + b'0001234\x00' + bytes(400), os.urandom(4096)):
            self.assertNotEqual(E.sniff(body, 'x.bin'), 'tar')


class RtfObjects(Base):
    def test_a_script_packaged_in_an_rtf_is_opened(self):
        r = self.found('letter.rtf', rtf(ole_package('run.bat', BAD.encode())))
        self.assertEqual(r['kind'], 'rtf')
        self.assertIn('embedded program or script', why(r))

    def test_hex_broken_up_the_ways_word_accepts_is_still_read(self):
        self.found('split.rtf', rtf(ole_package('run.bat', BAD.encode()), broken_up=True))
        self.found('letter.doc', rtf(ole_package('run.bat', BAD.encode()), broken_up=True))     # Word goes by content

    def test_a_script_packaged_in_a_document_embedded_in_the_rtf_is_opened(self):
        """Newer Word wraps the package in a small document of its own (a Compound File) before writing it out."""
        native = ole_package('run.bat', BAD.encode())
        native = native[native.index(b'\x02\x00run.bat'):]
        inner = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + bytes(504) + struct.pack('<I', len(native)) + native + bytes(300)
        obj = struct.pack('<III', 0x0501, 2, 8) + b'Package\x00'.replace(b'Package', b'Word.Do') + bytes(8) \
            + struct.pack('<I', len(inner)) + inner
        self.found('wrapped.rtf', rtf(obj))

    def test_an_rtf_with_a_harmless_object_or_none_is_left_alone(self):
        self.clean('plain.rtf', b'{\\rtf1\\ansi Hello.\\par It costs 5\\\'80 and the path is C:\\\\objdata\\\\x.\\par }')
        self.clean('note.rtf', rtf(ole_package('notes.txt', GOOD)))

    def test_an_object_that_cannot_be_read_is_said_to_be_unread(self):
        r = scan(write(os.path.join(self.d, 'odd.rtf'), b'{\\rtf1{\\object\\objemb{\\*\\objdata 01050000zz0200}}}'))
        self.assertTrue(r.get('incomplete'), why(r))
        r = scan(write(os.path.join(self.d, 'odd2.rtf'), rtf(b'\x01\x05\x00\x00\x02\x00\x00\x00\xff\xff\xff\x7fPackage')))
        self.assertTrue(r.get('incomplete'), why(r))


class Mail(Base):
    def test_base64_attachment_is_opened(self):
        r = self.found('invoice.eml', eml([('run.bat', BAD.encode(), 'base64')]))
        self.assertEqual(r['kind'], 'eml')

    def test_quoted_printable_attachment_is_opened(self):
        self.found('qp.eml', eml([('notes.txt', GOOD, 'base64'), ('run.bat', BAD.encode(), 'quoted-printable')]))

    def test_attachment_of_a_forwarded_message_and_a_zip_are_opened(self):
        inner = email.message_from_bytes(eml([('run.bat', BAD.encode(), 'base64')]), _class=email.message.EmailMessage)
        self.found('fwd.eml', eml([], nested=inner))
        r = scan(write(os.path.join(self.d, 'zipped.eml'), eml([('docs.zip', zip_bytes([('run.bat', BAD)]), 'base64')])))
        self.assertIn('contains "docs.zip"', why(r))
        self.assertIn(r['level'], RISKY, why(r))

    def test_a_name_written_in_encoded_words_is_read(self):
        raw = eml([('run.bat', BAD.encode(), 'base64')]).replace(b'filename="run.bat"', b'filename="=?utf-8?B?cnVuLmJhdA==?="')
        self.assertIn(b'=?utf-8?B?', raw)
        self.found('encoded.eml', raw)

    def test_mail_saved_under_another_name_is_opened_and_a_plain_note_is_not_mail(self):
        self.found('message.dat', eml([('run.bat', BAD.encode(), 'base64')]))
        for note in (b'To: do this week\r\n- water the plants\r\n', b'Subject: none\r\n\r\nJust a note.\r\n', GOOD * 9):
            self.assertEqual(E.sniff(note, 'note.txt'), 'other')

    def test_ordinary_mail_is_left_alone(self):
        self.clean('hello.eml', eml([]))
        self.clean('photo.eml', eml([('notes.txt', GOOD, 'base64'), ('minutes.rtf', b'{\\rtf1 Hello.}', 'base64')]))

    def test_a_mail_file_inside_a_zip_is_opened(self):
        r = scan(write(os.path.join(self.d, 'mail.zip'), zip_bytes([('Invoice.eml', eml([('run.bat', BAD.encode(), 'base64')]))])))
        self.assertIn(r['level'], RISKY, why(r))


class Hostile(unittest.TestCase):
    """Cut short, scribbled on or built to loop: none of it may raise or hang, whatever the result is."""
    def setUp(self):
        self.d = _env.work_dir('hostile')
        self.n = 0

    def survive(self, name, data):
        self.n += 1
        p = write(os.path.join(self.d, f'{self.n}-{name}'), data)
        t = time.time()
        r = E.finalize(E.analyze_file(p, E.new_ctx(seconds=20)))
        self.assertLess(time.time() - t, 20, name)
        self.assertEqual(r['error'], '', (name, r['error']))
        self.assertIn(r['level'], E.LEVELS)
        return r

    def mangle(self, name, data, cuts=10, scribbles=25):
        rnd = random.Random(len(data))
        for i in range(1, cuts + 1):
            self.survive(name, data[:len(data) * i // (cuts + 1)])
            self.survive(name, data[:len(data) * i // (cuts + 1)] + data[-512:])
        for _ in range(scribbles):
            b = bytearray(data)
            for _ in range(rnd.choice((1, 4, 16))):
                at = rnd.randrange(len(b))
                n = rnd.choice((1, 2, 4, 8))
                b[at:at + n] = rnd.choice((b'\xff' * n, bytes(n), bytes(rnd.randrange(256) for _ in range(n))))
            self.survive(name, bytes(b))

    def test_fixed_vhd(self):
        self.mangle('f.vhd', vhd_fixed(mbr(fat_volume(BAD_FILES))))
        self.mangle('g.vhd', vhd_fixed(gpt(fat_volume(BAD_FILES))), cuts=3)
        self.mangle('n.vhd', vhd_fixed(mbr(ntfs_volume({'docs/setup.cmd': (BAD * 20).encode(), 'run.bat': BAD.encode()}), 7)))
        self.mangle('e.vhd', vhd_fixed(mbr(exfat_volume({'run.bat': BAD.encode(), 'big.cmd': (BAD * 20).encode()}), 7)))
        self.survive('only-footer.vhd', _footer(1 << 40, 2))
        self.survive('tiny.vhd', b'conectix')

    def test_cut_short_image_is_not_called_clean(self):
        whole = vhd_fixed(mbr(fat_volume(BAD_FILES)))
        r = self.survive('cut.vhd', whole[:6 * 512] + whole[-512:])
        self.assertTrue(r.get('incomplete'), r['reasons'])

    def test_fat_folder_that_lists_itself_and_file_chain_that_loops(self):
        vol = bytearray(fat_volume({'README.TXT': GOOD, 'docs/run.bat': (BAD * 12).encode()}))
        fat = vol[512:1024]
        for c in range(2, 12):                          # every cluster points back at cluster 2
            o = c + c // 2
            cur = struct.unpack_from('<H', fat, o)[0]
            struct.pack_into('<H', fat, o, (cur & 0x000f) | (2 << 4) if c & 1 else (cur & 0xf000) | 2)
        vol[512:1024] = fat
        self.survive('loop.vhd', vhd_fixed(mbr(bytes(vol))))
        vol = bytearray(fat_volume({'docs/run.bat': BAD.encode()}))
        root = bytes(vol[1024:1056])
        at = (4 + struct.unpack_from('<H', root, 26)[0] - 2) * 512
        vol[at + 32:at + 64] = root                     # the folder holds an entry for itself
        self.survive('self.vhd', vhd_fixed(mbr(bytes(vol))))

    def test_dynamic_vhd(self):
        good = vhd_dynamic(mbr(fat_volume(BAD_FILES)))
        self.mangle('d.vhd', good)
        for block in (0, 1, 3, 0xffffffff):
            b = bytearray(good)
            struct.pack_into('>I', b, 512 + 32, block)
            self.assertTrue(self.survive('block.vhd', bytes(b)).get('incomplete'))
        b = bytearray(good)
        struct.pack_into('>Q', b, 16, 1 << 62)              # the second header is said to be far past the end
        struct.pack_into('>Q', b, len(b) - 512 + 16, 1 << 62)
        self.assertTrue(self.survive('far.vhd', bytes(b)).get('incomplete'))

    def test_vhdx(self):
        good = vhdx(mbr(fat_volume(BAD_FILES)))
        self.mangle('x.vhdx', good[:0x50000], cuts=4, scribbles=10)
        rnd = random.Random(7)
        for _ in range(25):                             # scribble where the structures are, not in the empty megabytes
            b = bytearray(good)
            for _ in range(4):
                at = rnd.choice((0x30000, 0x40000, 1 << 20, (1 << 20) + 0x10000, 2 << 20, 3 << 20)) + rnd.randrange(96)
                b[at] = rnd.randrange(256)
            self.survive('x.vhdx', bytes(b))
        self.assertTrue(self.survive('head.vhdx', good[:0x30000]).get('incomplete'))
        self.assertTrue(self.survive('tiny.vhdx', b'vhdxfile').get('incomplete'))

    def test_old_tar(self):
        self.mangle('o.tar', tar_v7({'docs/readme.txt': GOOD, 'run.bat': BAD.encode()}))
        huge = bytearray(tar_v7({'run.bat': BAD.encode()}))
        huge[124:136] = b'77777777777\x00'
        huge[148:156] = b' ' * 8
        huge[148:156] = b'%06o\x00 ' % sum(huge[:512])
        r = self.survive('huge.tar', bytes(huge))
        self.assertEqual(r['kind'], 'tar')

    def test_rtf(self):
        self.mangle('r.rtf', rtf(ole_package('run.bat', BAD.encode()), broken_up=True))
        self.survive('open.rtf', b'{\\rtf1{\\object{\\*\\objdata 0105')
        self.survive('deep.rtf', b'{\\rtf1{\\object{\\*\\objdata ' + b'{' * 300000 + b'01' + b'}' * 1000)
        self.survive('many.rtf', b'{\\rtf1' + b'{\\object{\\*\\objdata 01050000}}' * 20000 + b'}')
        self.survive('bin.rtf', b'{\\rtf1{\\object{\\*\\objdata 0105\\bin99999999999 xx}}}')
        self.survive('slashes.rtf', b'{\\rtf1{\\object{\\*\\objdata ' + b'\\' * 200000 + b'}}}')
        r = self.survive('lying.rtf', rtf(ole_package('run.bat', BAD.encode())[:-40]))
        self.assertTrue(r.get('incomplete') or 'run.bat' in ' '.join(t for _, t, _ in r['reasons']), r['reasons'])

    def test_eml(self):
        self.mangle('m.eml', eml([('run.bat', BAD.encode(), 'base64'), ('a.zip', zip_bytes([('x.txt', GOOD)]), 'base64')]))
        deep = b''.join(b'Content-Type: multipart/mixed; boundary="b%d"\r\n\r\n--b%d\r\n' % (i, i) for i in range(3000))
        self.survive('deep.eml', b'From: a@example.invalid\r\nMIME-Version: 1.0\r\n' + deep + b'Content-Type: text/plain\r\n\r\nhi\r\n')
        many = b''.join(b'--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="f%d.bat"\r\n'
                        b'\r\necho hello\r\n' % i for i in range(3000))
        r = self.survive('many.eml', b'From: a@example.invalid\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n'
                         + many + b'--b--\r\n')
        self.assertTrue(r.get('incomplete'), r['reasons'])
        self.survive('bad64.eml', b'From: a@example.invalid\r\nMIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n'
                                  b'Content-Disposition: attachment; filename="x.bat"\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not base64!!!\r\n')
        self.survive('empty.eml', b'\r\n')


if __name__ == '__main__':
    unittest.main()
