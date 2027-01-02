# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Aegis: Ellis's offline learned check for Windows programs (PE files).

A gradient-boosted tree model scores how closely a program's structure (headers, sections, imports, exports, strings
and byte statistics) matches malware. Its training data is the public EMBER2024 feature set (features and labels
only; Apache-2.0; Joyce et al., KDD 2025). It runs entirely on this PC: no network, no telemetry, standard library
only. It adds soft points to a scan, never overrides hard evidence, and never acts alone (see DETECTIONS.md).

The features follow the EMBER2024 layout and pefile's reading rules, so the shipped model sees a file here the way it
saw its data. The model file is pinned by SHA-256 and also carries a few reference inputs with their expected scores,
which the tests use to check this scorer.
"""
import os, re, sys, json, math, struct, hashlib, datetime, functools, collections, threading
from array import array

MB = 1024 * 1024
BYTES_CAP = 4 * MB          # byte/string statistics only for files up to this size; above it they are "missing"
MAX_FILE = 256 * MB         # Aegis does not look at bigger programs (or ones Ellis only read in part)
MODEL_FILE = os.path.join(getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__))), 'aegis_model.json')
MODEL_SHA256 = 'b7d4c08a035687f984085d6fca787b53fcc55830e530edb2f62d0916c548bc7a'           # pinned when the model is exported; a mismatch disables Aegis

# ---------------------------------------------------------------------------------------------------- name tables
MACHINES = ['UNKNOWN', 'I386', 'R3000', 'R4000', 'R10000', 'WCEMIPSV2', 'ALPHA', 'SH3', 'SH3DSP', 'SH3E', 'SH4',
            'SH5', 'ARM', 'THUMB', 'ARMNT', 'AM33', 'POWERPC', 'POWERPCFP', 'IA64', 'MIPS16', 'ALPHA64', 'AXP64',
            'MIPSFPU', 'MIPSFPU16', 'TRICORE', 'CEF', 'EBC', 'RISCV32', 'RISCV64', 'RISCV128', 'LOONGARCH32',
            'LOONGARCH64', 'AMD64', 'M32R', 'ARM64', 'CEE']
MACHINE_CODES = {0x0: 'UNKNOWN', 0x14c: 'I386', 0x162: 'R3000', 0x166: 'R4000', 0x168: 'R10000', 0x169: 'WCEMIPSV2',
                 0x184: 'ALPHA', 0x1a2: 'SH3', 0x1a3: 'SH3DSP', 0x1a4: 'SH3E', 0x1a6: 'SH4', 0x1a8: 'SH5',
                 0x1c0: 'ARM', 0x1c2: 'THUMB', 0x1c4: 'ARMNT', 0x1d3: 'AM33', 0x1f0: 'POWERPC', 0x1f1: 'POWERPCFP',
                 0x200: 'IA64', 0x266: 'MIPS16', 0x284: 'ALPHA64', 0x366: 'MIPSFPU', 0x466: 'MIPSFPU16',
                 0x520: 'TRICORE', 0xcef: 'CEF', 0xebc: 'EBC', 0x5032: 'RISCV32', 0x5064: 'RISCV64',
                 0x5128: 'RISCV128', 0x6232: 'LOONGARCH32', 0x6264: 'LOONGARCH64', 0x8664: 'AMD64', 0x9041: 'M32R',
                 0xaa64: 'ARM64', 0xc0ee: 'CEE'}
SUBSYSTEMS = ['UNKNOWN', 'NATIVE', 'WINDOWS_GUI', 'WINDOWS_CUI', 'OS2_CUI', 'POSIX_CUI', 'NATIVE_WINDOWS',
              'WINDOWS_CE_GUI', 'EFI_APPLICATION', 'EFI_BOOT_SERVICE_DRIVER', 'EFI_RUNTIME_DRIVER', 'EFI_ROM', 'XBOX',
              'WINDOWS_BOOT_APPLICATION']
SUBSYSTEM_CODES = {0: 'UNKNOWN', 1: 'NATIVE', 2: 'WINDOWS_GUI', 3: 'WINDOWS_CUI', 5: 'OS2_CUI', 7: 'POSIX_CUI',
                   8: 'NATIVE_WINDOWS', 9: 'WINDOWS_CE_GUI', 10: 'EFI_APPLICATION', 11: 'EFI_BOOT_SERVICE_DRIVER',
                   12: 'EFI_RUNTIME_DRIVER', 13: 'EFI_ROM', 14: 'XBOX', 16: 'WINDOWS_BOOT_APPLICATION'}
IMAGE_CHARS = ['RELOCS_STRIPPED', 'EXECUTABLE_IMAGE', 'LINE_NUMS_STRIPPED', 'LOCAL_SYMS_STRIPPED', 'AGGRESIVE_WS_TRIM',
               'LARGE_ADDRESS_AWARE', '16BIT_MACHINE', 'BYTES_REVERSED_LO', '32BIT_MACHINE', 'DEBUG_STRIPPED',
               'REMOVABLE_RUN_FROM_SWAP', 'NET_RUN_FROM_SWAP', 'SYSTEM', 'DLL', 'UP_SYSTEM_ONLY', 'BYTES_REVERSED_HI']
DLL_CHARS = [(0x20, 'HIGH_ENTROPY_VA'), (0x40, 'DYNAMIC_BASE'), (0x80, 'FORCE_INTEGRITY'), (0x100, 'NX_COMPAT'),
             (0x200, 'NO_ISOLATION'), (0x400, 'NO_SEH'), (0x800, 'NO_BIND'), (0x1000, 'APPCONTAINER'),
             (0x2000, 'WDM_DRIVER'), (0x4000, 'GUARD_CF'), (0x8000, 'TERMINAL_SERVER_AWARE')]
# pefile's section flag list (a flag counts when any of its bits is set, as pefile does)
SECTION_CHARS = [(0x0, 'TYPE_REG'), (0x1, 'TYPE_DSECT'), (0x2, 'TYPE_NOLOAD'), (0x4, 'TYPE_GROUP'), (0x8, 'TYPE_NO_PAD'),
                 (0x10, 'TYPE_COPY'), (0x20, 'CNT_CODE'), (0x40, 'CNT_INITIALIZED_DATA'),
                 (0x80, 'CNT_UNINITIALIZED_DATA'), (0x100, 'LNK_OTHER'), (0x200, 'LNK_INFO'), (0x400, 'LNK_OVER'),
                 (0x800, 'LNK_REMOVE'), (0x1000, 'LNK_COMDAT'), (0x4000, 'MEM_PROTECTED'),
                 (0x4000, 'NO_DEFER_SPEC_EXC'), (0x8000, 'GPREL'), (0x8000, 'MEM_FARDATA'), (0x10000, 'MEM_SYSHEAP'),
                 (0x20000, 'MEM_PURGEABLE'), (0x20000, 'MEM_16BIT'), (0x40000, 'MEM_LOCKED'), (0x80000, 'MEM_PRELOAD')] +                 [(k << 20, f'ALIGN_{1 << (k - 1)}BYTES') for k in range(1, 15)] +                 [(0xF00000, 'ALIGN_MASK'), (0x1000000, 'LNK_NRELOC_OVFL'), (0x2000000, 'MEM_DISCARDABLE'),
                 (0x4000000, 'MEM_NOT_CACHED'), (0x8000000, 'MEM_NOT_PAGED'), (0x10000000, 'MEM_SHARED'),
                 (0x20000000, 'MEM_EXECUTE'), (0x40000000, 'MEM_READ'), (0x80000000, 'MEM_WRITE')]
NAME_MAX = 0x200            # pefile reads library and function names up to this many bytes
DOS_MEMBERS = ['e_magic', 'e_cblp', 'e_cp', 'e_crlc', 'e_cparhdr', 'e_minalloc', 'e_maxalloc', 'e_ss', 'e_sp',
               'e_csum', 'e_ip', 'e_cs', 'e_lfarlc', 'e_ovno', 'e_oemid', 'e_oeminfo', 'e_lfanew']
DIR_NAMES = ['EXPORT', 'IMPORT', 'RESOURCE', 'EXCEPTION', 'SECURITY', 'BASERELOC', 'DEBUG', 'COPYRIGHT', 'GLOBALPTR',
             'TLS', 'LOAD_CONFIG', 'BOUND_IMPORT', 'IAT', 'DELAY_IMPORT', 'COM_DESCRIPTOR', 'RESERVED']
OPTIONAL_KEYS = ['major_image_version', 'minor_image_version', 'major_linker_version', 'minor_linker_version',
                 'major_operating_system_version', 'minor_operating_system_version', 'major_subsystem_version',
                 'minor_subsystem_version', 'sizeof_code', 'sizeof_headers', 'sizeof_image', 'sizeof_initialized_data',
                 'sizeof_uninitialized_data', 'sizeof_stack_reserve', 'sizeof_stack_commit', 'sizeof_heap_reserve',
                 'sizeof_heap_commit', 'address_of_entrypoint', 'base_of_code', 'image_base', 'section_alignment',
                 'checksum', 'number_of_rvas_and_sizes']

# the EMBER2024 string patterns (searched once per printable string; the count is how many strings match).
# They are copied exactly, slips included ('email_addr' is the MAC pattern again, 'KHEY_', 'onlick'): the model
# was trained on what these count, so "correcting" one here would feed it numbers it has never seen.
STRING_PATTERNS = {
    'url': r"\b(?:http|https|ftp):\/\/[a-zA-Z0-9-._~:?#[\]@!$&'()*+,;=]+",
    'ipv4_addr': r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
    'ipv6_addr': r'\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|'
                 r'\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b',
    'mac_addr': r'\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b',
    'email_addr': r'\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b',
    'btc_wallet': r'[13][a-km-zA-HJ-NP-Z1-9]{25,34}',
    'file_path': r'\bC:/', 'dos_msg': r'!This program ', 'registry_key': r'\b(?:KHEY_|KHLM|HKCU)',
    '/dev/': '/dev/', '/proc/': '/proc/', '/bin/': '/bin/', '/usr/': '/usr/', '/tmp/': '/tmp/',
    '/URI': '/URI', '/FlateDecode': '/FlateDecode', '/EmbeddedFile': '/EmbeddedFile',
    'Invoke-Expression': 'Invoke-Expression', 'Invoke-Command': 'Invoke-Command', 'Start-process': 'Start-process',
    'base64string': 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', 'crypt': 'crypt',
}
_NOCASE = {'html': 'html', 'javascript': 'javascript', '<script': '<script', '.click(': '.click', 'onlick': 'onclick',
           'powershell': 'powershell', 'get': 'GET /', 'post': 'POST /', 'http': 'HTTP/', 'http://': 'http://',
           'https://': 'https://', 'ftp': 'ftp:', 'useragent': 'User-Agent', 'cookie': 'cookie',
           'internet': 'internet', 'download': 'download', 'connect': 'connect', 'base64': 'base64',
           'encode': 'encode', 'decode': 'decode'}
_NOCASE.update({w: w for w in ('cache certificate clipboard command create debug delete desktop directory disk '
                               'environment enum exit file hostname install hidden keyboard memory module mutex '
                               'password privilege process remote resource security service shell snapshot system '
                               'thread token wallet window').split()})
_META = set('.^$*+?{}[]|()\\')


def _matcher(k, v, nocase):
    """(key, literal text or None, lower-case?, compiled pattern). Plain-text patterns are counted with str.find,
    which gives the same answer as the pattern and is much faster."""
    if not _META & set(v):
        return k, (v.lower() if nocase else v), nocase, None
    return k, None, nocase, re.compile(v, re.IGNORECASE if nocase else 0)


# Speed only: a piece that every match of the slow patterns has in it, and that is found quickly. Neither holds a newline, so a string
# without the piece has no match, and only the others are looked at.
_ALWAYS = {
    'url': '://', 'ipv4_addr': r'\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]', 'ipv6_addr': r':(?::|[A-Fa-f0-9]{1,4}:)',
    'mac_addr': r'[:-][0-9A-Fa-f]{2}[:-]', 'email_addr': r'[:-][0-9A-Fa-f]{2}[:-]', 'file_path': 'C:/', 'registry_key': r'HKCU|KH(?:EY_|LM)'}
_ALWAYS = {k: re.compile(v) for k, v in _ALWAYS.items()}


_STR_RX = [_matcher(k, v, False) for k, v in STRING_PATTERNS.items()] +           [_matcher(k, v, True) for k, v in _NOCASE.items()]
STRING_KEYS = sorted(k for k, *_ in _STR_RX)
_PRINTABLE = re.compile(rb'[\x20-\x7f][\x20-\x7f]{4,}')              # (the first one apart: then the search leaps to the next such byte)


# ---------------------------------------------------------------------------------------------------- helpers
def _entropy(counts, n):
    if not n:
        return 0.0
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log(p, 2)
    return e


_counted = threading.local()        # speed only: byte counts that the other half of a check will ask for as well
COUNTED_MIN, COUNTED_MAX = 4096, 2 << 20


_image = None                       # Pillow's Image, or False without it


def _histogram(b):
    """256 byte counts of b (bytes). Speed only: Pillow, which draws Ellis's own icon, counts the pixels of a grey picture, and that is what
    the bytes are to it: forty times faster than counting here. It reads no picture format for this, and nothing is missing without it."""
    global _image
    if _image is None:
        try:
            from PIL import Image as _image
        except Exception:
            _image = False
    if _image and 1024 <= len(b) < 1 << 30:
        try:
            counts = _image.frombuffer('L', (len(b), 1), b, 'raw', 'L', 0, 1).histogram()
            if len(counts) == 256 and sum(counts) == len(b):
                return counts
        except Exception:
            pass
    c = collections.Counter(b)
    return [c.get(i, 0) for i in range(256)]


def tally(b):
    """collections.Counter(b), for reading only. The rules of Ellis and Aegis both measure each section of a program: the
    first to ask leaves the counts here, the second takes them away again."""
    if type(b) is not bytes or len(b) < COUNTED_MIN:
        return collections.Counter(b)
    if len(b) > COUNTED_MAX:
        return collections.Counter({i: n for i, n in enumerate(_histogram(b)) if n})
    kept = _counted.__dict__
    c = kept.pop(b, None)
    if c is None:
        c = collections.Counter({i: n for i, n in enumerate(_histogram(b)) if n})
        room = COUNTED_MAX - len(b)
        while kept and sum(map(len, kept)) > room:
            del kept[next(iter(kept))]
        kept[b] = c
    return c


def forget_counts():
    """For the end of a file: what nobody took away again, up to 2 MB, stayed for as long as the thread that checked it."""
    _counted.__dict__.clear()


def byte_counts(b):
    """256 byte counts of b."""
    c = tally(b)
    return [c.get(i, 0) for i in range(256)]


@functools.lru_cache(maxsize=4096)       # (programs take most of their functions from the same few libraries)
def murmur3_32(data, seed=0):
    """MurmurHash3 x86 32-bit, as a signed int (the value scikit-learn's FeatureHasher uses)."""
    c1, c2, h, n = 0xcc9e2d51, 0x1b873593, seed & 0xffffffff, len(data)
    end = n & ~3
    for i in range(0, end, 4):
        k = int.from_bytes(data[i:i + 4], 'little')
        k = (k * c1) & 0xffffffff
        k = ((k << 15) | (k >> 17)) & 0xffffffff
        k = (k * c2) & 0xffffffff
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xffffffff
        h = (h * 5 + 0xe6546b64) & 0xffffffff
    k, tail = 0, n & 3
    if tail >= 3:
        k ^= data[end + 2] << 16
    if tail >= 2:
        k ^= data[end + 1] << 8
    if tail >= 1:
        k ^= data[end]
        k = (k * c1) & 0xffffffff
        k = ((k << 15) | (k >> 17)) & 0xffffffff
        k = (k * c2) & 0xffffffff
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85ebca6b) & 0xffffffff
    h ^= h >> 13
    h = (h * 0xc2b2ae35) & 0xffffffff
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def hash_into(out, off, n, items, alternate_sign=True):
    """scikit-learn FeatureHasher: items are (name, value) pairs; adds them into out[off:off+n]."""
    for name, value in items:
        h = murmur3_32(name.encode('utf-8'))
        i = abs(h) % n
        out[off + i] += value * (-1 if alternate_sign and h < 0 else 1)


# ---------------------------------------------------------------------------------------------------- PE parser
class _Sec:
    __slots__ = ('name', 'vs', 'va', 'rs', 'rp', 'ch', 'rp_adj', 'va_adj', 'lo', 'hi')


def _cstr(m, off, mx=512):
    if off is None or off < 0 or off >= len(m):
        return None
    end = m.find(b'\x00', off, min(len(m), off + mx))
    return bytes(m[off:end if end != -1 else off + mx])


def raw_features(data, size=None, ordinals=None):
    """EMBER2024-layout raw features of a PE file, or None if it is not one Aegis can read.
    `data` is the whole file (bytes or mmap). `ordinals` names imports by number from the few Windows libraries that
    are usually linked that way (as pefile does; the table ships inside the model file)."""
    m = data
    n = len(m)
    if size is not None and size != n:
        return None                                   # only part of the file was read
    if n < 0x40 or bytes(m[:2]) != b'MZ':
        return None
    try:
        dos = struct.unpack_from('<14H', m, 0)
        oem = struct.unpack_from('<HH', m, 0x24)
        e_lfanew = struct.unpack_from('<I', m, 0x3c)[0]
        if e_lfanew + 24 > n or bytes(m[e_lfanew:e_lfanew + 4]) != b'PE\x00\x00':
            return None
        machine, nsec, ts, ptr_sym, nsym, optsz, chars = struct.unpack_from('<HHIIIHH', m, e_lfanew + 4)
        opt = e_lfanew + 24
        magic = struct.unpack_from('<H', m, opt)[0]
        pe64 = magic == 0x20b
        if magic not in (0x10b, 0x20b):
            return None
        (maj_l, min_l, sz_code, sz_init, sz_uninit, aoep, base_code) = struct.unpack_from('<BBIIIII', m, opt + 2)
        if pe64:
            image_base = struct.unpack_from('<Q', m, opt + 24)[0]
        else:
            image_base = struct.unpack_from('<I', m, opt + 28)[0]
        (sec_align, file_align, maj_os, min_os, maj_img, min_img, maj_ss, min_ss, _w32, sz_img, sz_hdr, csum,
         subsys, dllch) = struct.unpack_from('<IIHHHHHHIIIIHH', m, opt + 32)
        if pe64:
            st_res, st_com, hp_res, hp_com, _lf, nrva = struct.unpack_from('<QQQQII', m, opt + 72)
            dd = opt + 112
        else:
            st_res, st_com, hp_res, hp_com, _lf, nrva = struct.unpack_from('<IIIIII', m, opt + 72)
            dd = opt + 96
    except struct.error:
        return None
    dirs = []
    for i in range(min(nrva, 16)):
        if dd + 8 * i + 8 > n:
            break
        dirs.append(struct.unpack_from('<II', m, dd + 8 * i))
    # sections
    secs = []
    so = opt + optsz
    for i in range(min(nsec, 0x800)):
        s = so + 40 * i
        if s + 40 > n:
            break
        x = _Sec()
        x.name = bytes(m[s:s + 8])
        x.vs, x.va, x.rs, x.rp = struct.unpack_from('<IIII', m, s + 8)
        x.ch = struct.unpack_from('<I', m, s + 36)[0]
        x.rp_adj = x.rp & ~0x1ff
        if sec_align < 0x1000 and x.rp == x.va:
            x.rp_adj = x.va
        sa = file_align if sec_align < 0x1000 else sec_align
        x.va_adj = sa * int(x.va / sa) if sa and x.va % sa else x.va
        secs.append(x)
    for i, x in enumerate(secs):                      # pefile's contains_rva range
        nxt = secs[i + 1].va if i + 1 < len(secs) else None
        if n - x.rp_adj < x.rs:
            sz = x.vs
        else:
            sz = max(x.rs, x.vs)
        if nxt is not None and nxt > x.va and x.va_adj + sz > nxt:
            sz = nxt - x.va_adj
        x.lo, x.hi = x.va_adj, x.va_adj + sz

    def sec_of(rva):
        for x in secs:
            if x.lo <= rva < x.hi:
                return x
        return None

    def off_of(rva):
        x = sec_of(rva)
        if x is None:
            return rva if rva < n else None
        return rva - x.va_adj + x.rp_adj

    small = n <= BYTES_CAP
    raw = {}
    blob = (m if isinstance(m, bytes) else bytes(m)) if small else None
    raw['strings'] = string_features(blob) if small else None
    # header
    raw['header'] = {
        'coff': {'timestamp': ts, 'machine': MACHINE_CODES.get(machine, 'UNKNOWN'), 'number_of_sections': nsec,
                 'number_of_symbols': nsym, 'sizeof_optional_header': optsz, 'pointer_to_symbol_table': ptr_sym,
                 'characteristics': [nm for b, nm in enumerate(IMAGE_CHARS) if chars & (1 << b)]},
        'optional': {'magic': magic, 'subsystem': SUBSYSTEM_CODES.get(subsys, 'UNKNOWN'),
                     'major_image_version': maj_img, 'minor_image_version': min_img,
                     'major_linker_version': maj_l, 'minor_linker_version': min_l,
                     'major_operating_system_version': maj_os, 'minor_operating_system_version': min_os,
                     'major_subsystem_version': maj_ss, 'minor_subsystem_version': min_ss,
                     'sizeof_code': sz_code, 'sizeof_headers': sz_hdr, 'sizeof_image': sz_img,
                     'sizeof_initialized_data': sz_init, 'sizeof_uninitialized_data': sz_uninit,
                     'sizeof_stack_reserve': st_res, 'sizeof_stack_commit': st_com,
                     'sizeof_heap_reserve': hp_res, 'sizeof_heap_commit': hp_com,
                     'address_of_entrypoint': aoep, 'base_of_code': base_code, 'image_base': image_base,
                     'section_alignment': sec_align, 'checksum': csum, 'number_of_rvas_and_sizes': nrva,
                     'dll_characteristics': [nm for b, nm in DLL_CHARS if dllch & b]},
        'dos': dict(zip(DOS_MEMBERS, list(dos) + list(oem) + [e_lfanew])),
    }
    # sections
    entry = ''
    for x in secs:
        if x.lo <= aoep < x.hi:
            entry = _sname(x.name)
    if not entry:
        for x in secs:
            if x.ch & 0x20000000:
                entry = _sname(x.name)
                break
    # overlay (pefile.get_overlay_data_start_offset)
    best = (0, 0)

    def bigger(o_s):
        return o_s if sum(best) < sum(o_s) <= n else best
    best = bigger((opt, optsz))
    for x in secs:
        best = bigger((x.rp, x.rs))
    for i, (va, sz) in enumerate(dirs):
        if i == 4:
            continue
        o = off_of(va)
        if o is not None:
            best = bigger((o, sz))
    ov_start = sum(best) if n > sum(best) else None
    # byte counts: each byte is counted once, in pieces cut at every section and overlay edge, and the file, section
    # and overlay statistics are summed from the pieces (pefile reads a section as data[PointerToRawData_adj:end])
    ranges = [(min(x.rp_adj, n), min(min(x.rp_adj + x.rs, x.rp + x.rs), n)) for x in secs]
    if small:
        cuts = {0, n} | {a for a, c in ranges if c > a} | {c for a, c in ranges if c > a}
        if ov_start is not None:
            cuts.add(ov_start)
        cuts = sorted(cuts)
        at = {c: i for i, c in enumerate(cuts)}
        cum = [[0] * 256]                               # running totals, so any range of pieces costs 256 steps
        for a, c in zip(cuts, cuts[1:]):
            cnt = byte_counts(blob[a:c])
            prev = cum[-1]
            cum.append([prev[k] + cnt[k] for k in range(256)])

        def counts_in(a, c):
            hi, lo = cum[at[c]], cum[at[a]]
            return [hi[k] - lo[k] for k in range(256)]
        hist = counts_in(0, n)
        raw['general'] = {'size': n, 'entropy': _entropy(hist, n)}
        raw['histogram'] = hist
    else:
        raw['general'] = {'size': n, 'entropy': None}
        raw['histogram'] = None
    slist = []
    for x, (a, c) in zip(secs, ranges):
        if small:
            ent = _entropy(counts_in(a, c), c - a) if c > a else 0.0
        else:
            ent = None
        slist.append({'name': _sname(x.name), 'size': x.rs, 'entropy': ent, 'vsize': x.vs,
                      'size_ratio': x.rs / n, 'vsize_ratio': x.rs / max(x.vs, 1),
                      'props': [nm for b, nm in SECTION_CHARS if x.ch & b]})
    if ov_start is None:
        overlay = {'size': 0, 'size_ratio': 0, 'entropy': 0}
    else:
        ov_n = n - ov_start
        overlay = {'size': ov_n, 'size_ratio': ov_n / n,
                   'entropy': _entropy(counts_in(ov_start, n), ov_n) if small else None}
    raw['section'] = {'entry': entry, 'sections': slist, 'overlay': overlay}
    # imports, exports
    raw['imports'] = _imports(m, dirs, off_of, pe64, ordinals or {})
    raw['exports'] = _exports(m, dirs, off_of, sec_of)
    # data directories
    has_relocs = int(len(dirs) > 5 and dirs[5][0] > 0 and dirs[5][1] > 0)
    dl = [{'has_relocs': has_relocs, 'has_dynamic_relocs': 0}]
    for i, (va, sz) in enumerate(dirs):
        dl.append({'name': DIR_NAMES[i], 'size': sz, 'virtual_address': va})
    raw['datadirectories'] = dl
    raw['richheader'] = _rich(m, opt)
    return raw


def _sname(b):
    return b.strip(b'\x00').decode('utf-8', 'ignore').lower()


IMPORTS_MAX = 65536     # in all; real programs have a few thousand. Entries that point at each other could mean millions


def _imports(m, dirs, off_of, pe64, ordinals):
    imports, left = {}, IMPORTS_MAX
    if len(dirs) < 2 or not dirs[1][0]:
        return imports
    off = off_of(dirs[1][0])
    step, flag = (8, 1 << 63) if pe64 else (4, 1 << 31)
    fmt = '<Q' if pe64 else '<I'
    try:
        for i in range(4096):
            if off is None or off + 20 * i + 20 > len(m):
                break
            oft, _t, _f, namerva, ft = struct.unpack_from('<IIIII', m, off + 20 * i)
            if not (oft or namerva or ft):
                break
            nm = _cstr(m, off_of(namerva) if namerva else None, NAME_MAX)
            if not nm:
                continue
            try:
                dll = nm.decode()
            except UnicodeDecodeError:
                continue
            funcs = []
            names = ordinals.get(dll.lower())
            t = off_of(oft) if oft else None
            if t is None or t >= len(m):
                t = off_of(ft) if ft else None
            for j in range(8192):
                if t is None or t + step * j + step > len(m) or left <= 0:
                    break
                left -= 1
                val = struct.unpack_from(fmt, m, t + step * j)[0]
                if not val:
                    break
                if val & flag:
                    o = val & 0xffff
                    funcs.append(names.get(str(o), f'ord{o}') if names is not None else f'{dll}:ordinal{o}')
                    continue
                o = off_of(val & 0x7fffffff)
                s = _cstr(m, o + 2 if o is not None else None, NAME_MAX)
                if s:
                    try:
                        funcs.append(s.decode()[:10000])
                    except UnicodeDecodeError:
                        pass
            imports[dll] = funcs
    except struct.error:
        pass
    return imports


_NAME_OK = frozenset(b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
                     b'!"#$%&\'()*+,-./:<>?[\\]^_`{|}~@')
MAX_EXPORTS, MAX_REPEATS = 0x2000, 120      # pefile's limits: past them it takes the table to be corrupt


def _exports(m, dirs, off_of, sec_of):
    """Exported names (or "ordinalN"), read the way pefile does, limits included."""
    n = len(m)
    if not dirs or not dirs[0][0]:
        return []
    rva, size = dirs[0]
    o = off_of(rva)
    if o is None or o + 40 > n:
        return []
    hdr = struct.unpack_from('<IIHHIIIIIII', m, o)
    base, nfun, nnam, a_fun, a_nam, a_ord = hdr[5:11]

    def table(addr, length):
        t = off_of(addr)
        if t is None or t >= n:
            return b''
        return bytes(m[t:t + max(0, min(n - t, length))])

    def until_eof(addr):
        t = off_of(addr)
        return n - t if t is not None else 0
    names = table(a_nam, min(until_eof(a_nam), nnam * 4))
    ords = table(a_ord, min(until_eof(a_ord), nnam * 4))
    funcs = table(a_fun, min(until_eof(a_fun), nfun * 4))

    def word(b, i):
        return struct.unpack_from('<H', b, 2 * i)[0] if 2 * i + 2 <= len(b) else None

    def dword(b, i):
        return struct.unpack_from('<I', b, 4 * i)[0] if 4 * i + 4 <= len(b) else None

    def boundary(addr):
        x = sec_of(addr)
        if x is None:
            return n
        end = min(min(x.rp_adj + x.rs, x.rp + x.rs), n)
        return x.va + max(0, end - min(x.rp_adj, n)) - addr

    out, seen_ord, counts, failed = [], set(), collections.Counter(), 10
    for i in range(max(0, min(nnam, boundary(a_nam) // 4))):
        so = word(ords, i)
        if so is None or so * 4 >= len(funcs):
            return []                               # pefile gives up on the whole export table
        addr = dword(funcs, so)
        if not addr:
            continue
        if rva <= addr < rva + size and off_of(addr) is None:
            continue
        na = dword(names, i)
        if na is None:
            failed -= 1
            if failed <= 0:
                break
            continue
        s = _cstr(m, off_of(na), NAME_MAX) or b''
        if not set(s) <= _NAME_OK:
            break
        if off_of(na) is None:
            failed -= 1
            if failed <= 0:
                break
            continue
        counts[(s, addr)] += 1
        if counts[(s, addr)] > 10 or len(counts) > MAX_EXPORTS:
            break
        seen_ord.add(base + so)
        out.append(s.decode()[:10000] if s else f'ordinal{base + so}')
    counts, failed = collections.Counter(), 10
    for idx in range(max(0, min(nfun, boundary(a_fun) // 4))):
        if idx + base in seen_ord:
            continue
        addr = dword(funcs, idx)
        if addr is None:
            failed -= 1
            if failed <= 0:
                return []                           # pefile drops the export table in this case
        if addr == 0:
            continue
        counts[addr] += 1
        if counts[addr] > MAX_REPEATS or len(counts) > MAX_EXPORTS:
            break
        out.append(f'ordinal{base + idx}')
    if not out and not any(hdr):
        return []
    return out


RICH_MAX = 64 * 1024


def _rich(m, opt):
    # A real one is a few hundred bytes right after 0x80. The file chooses where `opt` is, so without a limit of its
    # own a crafted program could have megabytes in between turned into lists of numbers.
    end = min(opt, len(m), 0x80 + RICH_MAX)
    i = m.find(b'Rich', 0x80, end)
    if i == -1:
        return []
    blob = bytes(m[0x80:i + 8])
    blob = blob[:4 * (len(blob) // 4)]
    words = list(struct.unpack('<%dI' % (len(blob) // 4), blob))
    RICH = 0x68636952
    if RICH not in words:
        return []
    key = words[words.index(RICH) + 1] if words.index(RICH) + 1 < len(words) else 0
    vals = []
    w = words[4:]
    for k in range(len(w) // 2):
        if w[2 * k] == RICH:
            break
        vals += [w[2 * k] ^ key, w[2 * k + 1] ^ key]
    return vals


def string_features(b):
    allstrings = _PRINTABLE.findall(b)
    if allstrings:
        joined = b''.join(allstrings)
        avlength = len(joined) / len(allstrings)
        dist = _histogram(joined)[0x20:0x80]
        csum = len(joined)
        H = _entropy(dist, csum)
    else:
        avlength, dist, csum, H = 0, [0] * 96, 0, 0.0
    # how many strings match each pattern: search the strings joined by newlines (no pattern matches a newline,
    # and \b behaves the same at a newline as at the start or end of a string); after a hit, carry on from the next
    # string, since each string counts once
    text = b'\n'.join(allstrings).decode('ascii')
    lower = text.lower()
    counts = {}
    for k, lit, nocase, rx in _STR_RX:
        seen = 0
        if lit is not None:
            t = lower if nocase else text
            i = t.find(lit)
            while i != -1:
                seen += 1
                j = t.find('\n', i)
                if j == -1:
                    break
                i = t.find(lit, j + 1)
        elif k in _ALWAYS:
            part = _ALWAYS[k].search(text)
            while part:
                i, j = text.rfind('\n', 0, part.start()) + 1, text.find('\n', part.end())
                j = len(text) if j == -1 else j
                seen += rx.search(text, i, j) is not None
                part = _ALWAYS[k].search(text, j)
        else:
            mt = rx.search(text)
            while mt:
                seen += 1
                j = text.find('\n', mt.start())
                if j == -1:
                    break
                mt = rx.search(text, j + 1)
        if seen:
            counts[k] = seen
    return {'numstrings': len(allstrings), 'avlength': avlength, 'printabledist': dist, 'printables': csum,
            'entropy': H, 'string_counts': counts}


# ---------------------------------------------------------------------------------------------------- vectorizer
NAN = float('nan')


def _feature_names():
    names = ['general.size', 'general.entropy']
    names += [f'histogram.{i}' for i in range(256)]
    names += ['strings.numstrings', 'strings.avlength', 'strings.printables', 'strings.entropy']
    names += [f'strings.dist.{i}' for i in range(96)]
    names += [f'strings.count.{k}' for k in STRING_KEYS]
    names += ['coff.timestamp', 'coff.number_of_sections', 'coff.number_of_symbols', 'coff.sizeof_optional_header',
              'coff.pointer_to_symbol_table', 'coff.machine', 'optional.subsystem', 'optional.magic']
    names += [f'optional.{k}' for k in OPTIONAL_KEYS]
    names += [f'coff.char.{c}' for c in IMAGE_CHARS] + [f'optional.dllchar.{c}' for _, c in DLL_CHARS]
    names += [f'dos.{k}' for k in DOS_MEMBERS]
    names += ['section.count', 'section.zero_size', 'section.empty_name', 'section.rx', 'section.w',
              'section.max_entropy', 'section.min_entropy', 'section.max_size_ratio', 'section.min_size_ratio',
              'section.max_vsize_ratio', 'section.min_vsize_ratio']
    names += [f'section.size_h{i}' for i in range(50)] + [f'section.vsize_h{i}' for i in range(50)]
    names += [f'section.entropy_h{i}' for i in range(50)] + [f'section.props_h{i}' for i in range(50)]
    names += [f'section.entry_h{i}' for i in range(10)]
    names += ['overlay.size', 'overlay.size_ratio', 'overlay.entropy']
    names += ['imports.functions', 'imports.libraries']
    names += [f'imports.lib_h{i}' for i in range(256)] + [f'imports.func_h{i}' for i in range(1024)]
    names += ['exports.count'] + [f'exports.h{i}' for i in range(128)]
    names += [f'dir.{d}.{w}' for d in DIR_NAMES for w in ('size', 'va')] + ['dir.has_relocs']
    names += ['rich.pairs'] + [f'rich.h{i}' for i in range(32)]
    return names


FEATURE_NAMES = _feature_names()
N_FEATURES = len(FEATURE_NAMES)
_IDX = {n: i for i, n in enumerate(FEATURE_NAMES)}
_MACH = {k: i for i, k in enumerate(MACHINES)}
_SUBS = {k: i for i, k in enumerate(SUBSYSTEMS)}


def _strip(s, prefix):
    return s[len(prefix):] if isinstance(s, str) and s.startswith(prefix) else s


def vectorize(raw):
    """Model input from raw features (EMBER2024 JSON or raw_features()). Missing values are NaN.
    Byte, string and entropy statistics count as missing for files over BYTES_CAP, in training as at run time."""
    v = [0.0] * N_FEATURES
    g = raw.get('general') or {}
    size = g.get('size') or 0
    small = size <= BYTES_CAP and raw.get('histogram') is not None
    i = 0
    v[0] = float(size)
    v[1] = float(g['entropy']) if small and g.get('entropy') is not None else NAN
    i = 2
    h = raw.get('histogram')
    if small:
        tot = float(sum(h)) or 1.0
        for k in range(256):
            v[i + k] = h[k] / tot
    else:
        for k in range(256):
            v[i + k] = NAN
    i += 256
    st = raw.get('strings')
    nstr = 4 + 96 + len(STRING_KEYS)
    if small and st:
        p = float(st['printables']) if st['printables'] > 0 else 1.0
        v[i:i + 4] = [st['numstrings'], st['avlength'], st['printables'], st['entropy']]
        dist = st['printabledist']
        for k in range(96):
            v[i + 4 + k] = dist[k] / p
        sc = st.get('string_counts') or {}
        for k, key in enumerate(STRING_KEYS):
            v[i + 100 + k] = float(sc.get(key, 0))
    else:
        for k in range(nstr):
            v[i + k] = NAN
    i += nstr
    hd = raw.get('header') or {}
    if hd:
        co, op, do = hd['coff'], hd['optional'], hd['dos']
        v[i:i + 8] = [co['timestamp'], co['number_of_sections'], co['number_of_symbols'],
                      co['sizeof_optional_header'], co['pointer_to_symbol_table'],
                      _MACH.get(_strip(co['machine'], 'IMAGE_FILE_MACHINE_'), 0),
                      _SUBS.get(_strip(op['subsystem'], 'IMAGE_SUBSYSTEM_'), 0), op.get('magic', 0)]
        i += 8
        for k in OPTIONAL_KEYS:
            v[i] = float(op.get(k, 0) or 0)
            i += 1
        cc = set(co['characteristics'])
        for c in IMAGE_CHARS:
            v[i] = 1.0 if c in cc else 0.0
            i += 1
        dc = set(op['dll_characteristics'])
        for _, c in DLL_CHARS:
            v[i] = 1.0 if c in dc else 0.0
            i += 1
        for k in DOS_MEMBERS:
            v[i] = float(do.get(k, 0) or 0)
            i += 1
    else:
        i += 8 + len(OPTIONAL_KEYS) + len(IMAGE_CHARS) + len(DLL_CHARS) + len(DOS_MEMBERS)
    se = raw.get('section') or {}
    secs = se.get('sections') or []
    base = i
    if se:
        ov = se.get('overlay') or {'size': 0, 'size_ratio': 0, 'entropy': 0}
        ents = [s['entropy'] for s in secs] + [ov['entropy'], 0]
        srat = [s['size_ratio'] for s in secs] + [ov['size_ratio'], 0]
        vrat = [s['vsize_ratio'] for s in secs] + [0]
        v[i:i + 11] = [len(secs), sum(1 for s in secs if s['size'] == 0), sum(1 for s in secs if s['name'] == ''),
                       sum(1 for s in secs if 'MEM_READ' in s['props'] and 'MEM_EXECUTE' in s['props']),
                       sum(1 for s in secs if 'MEM_WRITE' in s['props']),
                       max(ents) if small else NAN, min(ents) if small else NAN,
                       max(srat), min(srat), max(vrat), min(vrat)]
        i += 11
        hash_into(v, i, 50, [(s['name'], s['size']) for s in secs])
        hash_into(v, i + 50, 50, [(s['name'], s['vsize']) for s in secs])
        if small:
            hash_into(v, i + 100, 50, [(s['name'], s['entropy']) for s in secs])
        else:
            for k in range(50):
                v[i + 100 + k] = NAN
        hash_into(v, i + 150, 50, [(f"{s['name']}:{p}", 1) for s in secs for p in s['props']])
        hash_into(v, i + 200, 10, [(se.get('entry', ''), 1)])
        i += 210
        v[i:i + 3] = [ov['size'], ov['size_ratio'], ov['entropy'] if small else NAN]
        i += 3
    else:
        i = base + 11 + 210 + 3
    imp = raw.get('imports') or {}
    libs = list(set(l.lower() for l in imp))
    funcs = [l.lower() + ':' + e for l, el in imp.items() for e in el]
    v[i], v[i + 1] = float(len(funcs)), float(len(libs))
    hash_into(v, i + 2, 256, [(l, 1) for l in libs], alternate_sign=False)
    hash_into(v, i + 258, 1024, [(f, 1) for f in funcs], alternate_sign=False)
    i += 2 + 256 + 1024
    ex = raw.get('exports') or []
    v[i] = float(len(ex))
    hash_into(v, i + 1, 128, [(e, 1) for e in ex])
    i += 129
    dd = raw.get('datadirectories') or []
    if dd:
        for d in dd[1:]:
            name = d.get('name')
            if name in DIR_NAMES:
                k = DIR_NAMES.index(name)
                v[i + 2 * k], v[i + 2 * k + 1] = float(d['size']), float(d['virtual_address'])
        v[i + 32] = float(dd[0].get('has_relocs', 0))
    i += 33
    rh = raw.get('richheader') or []
    v[i] = float(len(rh) // 2)
    hash_into(v, i + 1, 32, [(str(rh[k]), rh[k + 1]) for k in range(0, len(rh) - 1, 2)])
    i += 33
    assert i == N_FEATURES, (i, N_FEATURES)
    # the model was trained on float32 inputs: round the same way so thresholds compare identically
    return array('f', v).tolist()


# ---------------------------------------------------------------------------------------------------- scorer
class Model:
    """Gradient-boosted trees exported from LightGBM to flat arrays. Each tree: split feature, threshold, flags
    (bit 0: missing goes left; bits 1-2: missing type 0 none / 1 zero / 2 NaN), left, right (a negative child c
    is leaf ~c), node values (for explanations) and leaf values."""

    def __init__(self, d):
        """d: the text of the model file (bytes), or what is in it. From the text each tree goes behind the others as soon as it has
        been read: with all of them read first, the memory they took stayed with Ellis, in pieces too small to be given back."""
        self.trees, self.cols = array('i'), tuple(map(array, 'HdBiidd'))
        if isinstance(d, bytes):
            d = json.loads(d, object_hook=lambda o: self._add(o) if 'lv' in o and 'iv' in o else o)
        else:
            d = {**d, 'trees': [self._add(t) for t in d['trees']]}
        if d.get('format') != 1 or d.get('n_features') != N_FEATURES or d.get('feature_names_sha256') != \
                hashlib.sha256('\n'.join(FEATURE_NAMES).encode()).hexdigest():
            raise ValueError('Aegis model does not match this version of Ellis')
        if d['trees'] != [None] * len(self.trees):
            raise ValueError('the model holds something else than trees')
        m, thr = self.cols[2], self.cols[1]
        self.zeros = any(x >> 1 == 1 for x in m)
        if not self.zeros:              # then a flag only has to say where a missing value goes (in the others it counts as 0)
            m[:] = array('B', [x & 1 if x >> 1 == 2 else int(0.0 <= v) for x, v in zip(m, thr)])
        self.meta = {k: d[k] for k in d if k != 'trees'}
        self.thresholds = d.get('thresholds', {})
        self.ordinals = d.get('ordinals', {})

    def _add(self, t):
        """Puts a tree behind the others. All of them are in the same few arrays: as arrays of their own, 3,300 trees took three times
        the memory. trees: the node each one starts with. A child counts from the first node, or leaf, of all."""
        try:
            t = {**t, **{x: array(kind, t[x]) for x, kind in (('f', 'H'), ('t', 'd'), ('m', 'B'), ('l', 'i'), ('r', 'i'), ('iv', 'd'), ('lv', 'd'))}}
        except OverflowError as e:
            raise ValueError(f'a number in the model is too large: {e}')
        f, thr, m, left, right, iv, lv = self.cols
        nodes, leaves, n, k = len(f), len(lv), len(t['f']), len(t['lv'])
        if not k or any(len(t[x]) != n for x in 'tmlr') or n and len(t['iv']) < n or any(c >= n or ~c >= k for x in 'lr' for c in t[x]):
            raise ValueError('a tree of the model points outside itself')
        for col, x in ((f, 'f'), (thr, 't'), (m, 'm'), (lv, 'lv')):
            col.extend(t[x])
        iv.extend(t['iv'][:n])
        for col, x in ((left, 'l'), (right, 'r')):
            col.extend([c + nodes if c >= 0 else c - leaves for c in t[x]])
        self.trees.append(nodes if n else ~leaves)      # (a tree can be a single leaf)

    def raw_score(self, x, explain=False):
        total = 0.0
        contrib = collections.defaultdict(float) if explain else None
        f, t, mt, left, right, iv, lv = self.cols
        if not self.zeros:                              # (mt: does a missing value go left?)
            if not explain:
                for node in self.trees:
                    while node >= 0:
                        val = x[f[node]]
                        node = left[node] if val <= t[node] or val != val and mt[node] else right[node]
                    total += lv[~node]
                return total, None
            for node in self.trees:
                while node >= 0:
                    val = x[f[node]]
                    nxt = left[node] if val <= t[node] or val != val and mt[node] else right[node]
                    contrib[f[node]] += (lv[~nxt] if nxt < 0 else iv[nxt]) - iv[node]
                    node = nxt
                total += lv[~node]
            return total, contrib
        isnan = math.isnan
        for node in self.trees:
            while node >= 0:
                val = x[f[node]]
                flags = mt[node]
                kind = flags >> 1
                if isnan(val) and kind != 2:
                    val = 0.0
                if (kind == 1 and -1e-35 <= val <= 1e-35) or (kind == 2 and isnan(val)):
                    nxt = left[node] if flags & 1 else right[node]
                else:
                    nxt = left[node] if val <= t[node] else right[node]
                if explain:
                    contrib[f[node]] += (lv[~nxt] if nxt < 0 else iv[nxt]) - iv[node]
                node = nxt
            total += lv[~node]
        return total, contrib

    def predict(self, x, explain=False):
        s, c = self.raw_score(x, explain)
        p = 1.0 / (1.0 + math.exp(-s)) if s > -700 else 0.0
        return p, c


_model = None
_model_error = ''


def load_model(path=MODEL_FILE, expect_sha256=None):
    """The bundled model, or None (with the reason in model_error()) if it is missing or does not verify."""
    global _model, _model_error
    if _model is not None and path == MODEL_FILE:
        return _model
    expect = MODEL_SHA256 if expect_sha256 is None else expect_sha256
    try:
        with open(path, 'rb') as f:
            blob = f.read()
        if expect and hashlib.sha256(blob).hexdigest() != expect:
            raise ValueError('Aegis model file has been changed')
        mdl = Model(blob)
        mdl.meta['_sha256'] = hashlib.sha256(blob).hexdigest()
    except (OSError, ValueError, KeyError, TypeError) as e:
        _model_error = str(e)
        return None
    if path == MODEL_FILE:
        _model = mdl
    return mdl


def model_error():
    return _model_error


_STAMP = re.compile(r'\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\dZ)?\Z')


def release_stamp(when=None):
    """The "released" value the export tool writes into every model: UTC, in a form that sorts in time order when
    compared as text. Models are told apart by it, so one without it can never replace the model in use."""
    when = when or datetime.datetime.now(datetime.timezone.utc)
    return when.astimezone(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _released(mdl):
    """When a model was released, or '' if it does not say (the 1.3.0 model) or says it some other way."""
    s = mdl.meta.get('released') if mdl else None
    return s if isinstance(s, str) and _STAMP.match(s) else ''


def install_model(blob, sha, models_dir):
    """Saves a downloaded model (already checked against its published SHA-256) for use from now on. Returns None,
    or why it was not used: it must load as a model for this version of Ellis and be newer than the one in use."""
    try:
        mdl = Model(blob)
    except (ValueError, KeyError, TypeError) as e:
        return f'the new model does not fit this version of Ellis ({str(e)[:80]})'
    cur = active_model()
    if not _released(mdl):
        return 'the new model does not say when it was released'
    if _released(mdl) <= _released(cur):
        return 'the new model is not newer than the one in use'
    os.makedirs(models_dir, exist_ok=True)
    path = os.path.join(models_dir, 'aegis_model.json')
    import seal
    for name, data in ((path, blob), (path + '.sha256', sha.encode())):
        seal.write_synced(name + '.tmp', data)      # else, after a power cut, it looks as if someone had changed it
    seal.about_to_write(path, blob)
    os.replace(path + '.tmp', path)
    os.replace(path + '.sha256.tmp', path + '.sha256')
    use_downloaded(models_dir)
    return None


_active = None


def use_downloaded(models_dir):
    """Switches to a model saved by install_model, if it is intact and newer than the bundled one. Returns True if
    it is now in use. Its own .sha256 file only shows that it is whole: any program can write both. The seal (seal.py)
    shows that Ellis put it there. A model without one, also from before Ellis sealed it, is not used; the next check
    for updates downloads it again."""
    global _active
    path = os.path.join(models_dir, 'aegis_model.json')
    try:
        with open(path + '.sha256', encoding='ascii') as f:
            sha = f.read().strip()
    except (OSError, ValueError):
        return False
    import seal
    if seal.active():
        state = seal.check(path, 2.0) if os.path.exists(path + '.seal') else seal.UNSEALED
        if state == seal.CHANGED:
            seal.note(path, 'model')
        if state != seal.OK:                    # also while it cannot be checked (seal.BUSY)
            return False
    mdl = load_model(path, expect_sha256=sha) if len(sha) == 64 else None
    if mdl is None or _released(mdl) <= _released(load_model()):
        return False
    _active = mdl
    return True


def active_model():
    return _active or load_model()


def active_sha256():
    """The SHA-256 of the model in use (so the updater knows whether the release has a different one)."""
    return _active.meta.get('_sha256', '') if _active else MODEL_SHA256


# what a feature means, for the reason text (by name prefix; first match wins)
_EXPLAIN = [('imports.func_h', 'the functions it uses from Windows'), ('imports.lib_h', 'the Windows libraries it uses'),
            ('imports.', 'how many functions it imports'), ('exports.', 'the functions it offers to others'),
            ('section.entropy', 'compressed or encrypted sections'), ('section.max_entropy', 'compressed or encrypted sections'),
            ('section.min_entropy', 'its section layout'), ('section.props', 'how its sections are marked (write/execute)'),
            ('section.entry', 'where the program starts running'), ('section.', 'its section layout'),
            ('overlay.', 'data appended after the program'), ('histogram.', 'its overall byte make-up'),
            ('general.entropy', 'how compressed or encrypted the file is'), ('general.size', 'its size'),
            ('strings.count.', 'the text inside it (addresses, commands, keywords)'),
            ('strings.', 'the readable text inside it'), ('rich.', 'the tools it was built with'),
            ('coff.timestamp', 'its build date'), ('coff.', 'its program header'),
            ('optional.dllchar', 'its security flags (ASLR/DEP/CFG)'), ('optional.', 'its program header'),
            ('dos.', 'its old DOS header'), ('dir.', 'its table of contents (data directories)')]


def explain(contrib, top=3):
    """Plain words for the features that pushed the score up most."""
    words = []
    for fi, val in sorted(contrib.items(), key=lambda kv: -kv[1]):
        if val <= 0:
            break
        name = FEATURE_NAMES[fi]
        w = next((t for p, t in _EXPLAIN if name.startswith(p)), 'its structure')
        if w not in words:
            words.append(w)
        if len(words) >= top:
            break
    return words


def score(data, size=None, model=None):
    """(probability, top reasons) for a PE file, or None when Aegis cannot or should not look at it."""
    if size is not None and size > MAX_FILE:
        return None
    mdl = model or active_model()
    if mdl is None:
        return None
    try:
        raw = raw_features(data, size, mdl.ordinals)
    except (struct.error, ValueError, IndexError, OverflowError, MemoryError):
        return None
    if raw is None:
        return None
    x = vectorize(raw)
    p = mdl.predict(x)[0]
    if p < mdl.thresholds.get('mild', 0):               # gives no points, so nobody asks why
        return p, []
    return p, explain(mdl.predict(x, explain=True)[1])


STRONG_POINTS, MILD_POINTS = 20, 10
# Almost certain: High by itself, unless a valid signature speaks for the program. Of 89,995 harmless programs from four weeks the
# model did not learn from, none came this far (the surest mistake was 0.9992), and 62% of 90,000 harmful ones did. Measured with
# this one model; another one has to bring its own limit ("sure"), or has none.
SURE_POINTS, SURE = 45, {MODEL_SHA256: 0.9999}
# From here on a valid signature of a publisher Ellis does not know no longer makes it harmless (engine.finalize). Of 49,068
# harmless programs with a signature in the same four weeks the surest mistake was 0.9953. Of 5,438
# harmful ones whose signature could be valid 38% are above (51% of all 10,128 with a signature, many of them broken).
DESPITE_SIGNATURE = {MODEL_SHA256: 0.998}


def despite_signature(p, model=None):
    """Is the model so sure that a signature alone should not settle it? Only for a model this was measured with."""
    mdl = model or active_model()
    limit = (mdl.thresholds.get('signed') or DESPITE_SIGNATURE.get(mdl.meta.get('_sha256'))) if mdl else None
    return bool(limit) and p >= max(limit, mdl.thresholds.get('strong') or 1)


def reason(p, why, model=None):
    """The (points, text) Ellis adds for an Aegis probability, or None. The points are soft: a valid signature
    discounts them and they never outweigh hard evidence (engine.finalize)."""
    mdl = model or active_model()
    th = mdl.thresholds if mdl else {}
    strong, mild = th.get('strong'), th.get('mild')
    if strong is None or mild is None:
        return None
    because = f' - mostly {", ".join(why)}' if why else ''
    sure = th.get('sure') or SURE.get(mdl.meta.get('_sha256'))
    if sure and p >= max(sure, strong):
        return SURE_POINTS, f'Aegis model: its structure looks almost exactly like malware the model learned from (score over 99.9%){because}'
    if p >= strong:
        return STRONG_POINTS, f'Aegis model: its structure looks much like malware the model learned from (score {p:.1%}){because}'
    if p >= mild:
        return MILD_POINTS, f'Aegis model: its structure looks somewhat like malware the model learned from (score {p:.1%}){because}'
    return None
