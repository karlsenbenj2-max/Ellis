# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The Ellis authors
"""Time zones and day boundaries for the daily check, from Windows' own time zone database.

A day runs from 12:00 am to 11:59:59 pm in the chosen time zone, daylight saving included. Zones are named by their
Windows key ("AUS Central Standard Time", "GMT Standard Time", ...). The setting 'auto' (or '') follows the time
zone Windows is set to. Everything here is read-only: nothing changes the PC's clock or time zone.
"""
import ctypes
import datetime
import threading
from ctypes import wintypes

UTC = datetime.timezone.utc
AUTO = 'auto'


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [('wYear', wintypes.WORD), ('wMonth', wintypes.WORD), ('wDayOfWeek', wintypes.WORD), ('wDay', wintypes.WORD),
                ('wHour', wintypes.WORD), ('wMinute', wintypes.WORD), ('wSecond', wintypes.WORD), ('wMilliseconds', wintypes.WORD)]


class DYNAMIC_TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [('Bias', wintypes.LONG), ('StandardName', wintypes.WCHAR * 32), ('StandardDate', SYSTEMTIME),
                ('StandardBias', wintypes.LONG), ('DaylightName', wintypes.WCHAR * 32), ('DaylightDate', SYSTEMTIME),
                ('DaylightBias', wintypes.LONG), ('TimeZoneKeyName', wintypes.WCHAR * 128),
                ('DynamicDaylightTimeDisabled', wintypes.BOOLEAN)]


_k32 = ctypes.WinDLL('kernel32', use_last_error=True)
_adv = ctypes.WinDLL('advapi32', use_last_error=True)
_PD = ctypes.POINTER(DYNAMIC_TIME_ZONE_INFORMATION)
_PS = ctypes.POINTER(SYSTEMTIME)
_k32.GetDynamicTimeZoneInformation.argtypes = [_PD]
_k32.GetDynamicTimeZoneInformation.restype = wintypes.DWORD
_k32.SystemTimeToTzSpecificLocalTimeEx.argtypes = [_PD, _PS, _PS]
_k32.SystemTimeToTzSpecificLocalTimeEx.restype = wintypes.BOOL
_k32.TzSpecificLocalTimeToSystemTimeEx.argtypes = [_PD, _PS, _PS]
_k32.TzSpecificLocalTimeToSystemTimeEx.restype = wintypes.BOOL
_adv.EnumDynamicTimeZoneInformation.argtypes = [wintypes.DWORD, _PD]
_adv.EnumDynamicTimeZoneInformation.restype = wintypes.DWORD

_lock = threading.Lock()
_zones = None                       # {key: (display, DYNAMIC_TIME_ZONE_INFORMATION)}


def _display_names():
    import winreg
    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones') as root:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, name) as k:
                        out[name] = str(winreg.QueryValueEx(k, 'Display')[0])
                except OSError:
                    pass
    except OSError:
        pass
    return out


def zones():
    """{key: (display, info)} for every time zone Windows knows, read once."""
    global _zones
    with _lock:
        if _zones is None:
            names = _display_names()
            z, i = {}, 0
            while True:
                d = DYNAMIC_TIME_ZONE_INFORMATION()
                if _adv.EnumDynamicTimeZoneInformation(i, ctypes.byref(d)) != 0:
                    break
                i += 1
                key = d.TimeZoneKeyName
                if key:
                    z[key] = (names.get(key) or key, d)
            _zones = z
        return _zones


def zone_list():
    """[{key, display}] sorted the way Windows lists them: by UTC offset, then name."""
    def offset(item):
        return -item[1][1].Bias
    return [{'key': k, 'display': v[0]} for k, v in sorted(zones().items(), key=lambda kv: (offset(kv), kv[1][0]))]


def windows_key():
    d = DYNAMIC_TIME_ZONE_INFORMATION()
    _k32.GetDynamicTimeZoneInformation(ctypes.byref(d))
    return d.TimeZoneKeyName or ''


def valid(setting):
    return setting in ('', AUTO) or setting in zones()


def resolve(setting):
    """The Windows key in use for a setting ('' and 'auto' follow Windows)."""
    if setting and setting != AUTO and setting in zones():
        return setting
    return windows_key()


def display(key):
    z = zones().get(key)
    return z[0] if z else (key or 'Windows time zone')


def _info(key):
    z = zones().get(key)
    if z:
        return z[1]
    d = DYNAMIC_TIME_ZONE_INFORMATION()
    _k32.GetDynamicTimeZoneInformation(ctypes.byref(d))
    return d


def _st(dt):
    return SYSTEMTIME(dt.year, dt.month, 0, dt.day, dt.hour, dt.minute, dt.second, dt.microsecond // 1000)


def _dt(st):
    return datetime.datetime(st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds * 1000)


def to_local(utc, key):
    """Aware UTC datetime -> naive local datetime in zone key."""
    u = _st(utc.astimezone(UTC))
    out = SYSTEMTIME()
    if not _k32.SystemTimeToTzSpecificLocalTimeEx(ctypes.byref(_info(key)), ctypes.byref(u), ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), 'SystemTimeToTzSpecificLocalTimeEx failed')
    return _dt(out)


def to_utc(local, key):
    """Naive local datetime in zone key -> aware UTC datetime."""
    l = _st(local)
    out = SYSTEMTIME()
    if not _k32.TzSpecificLocalTimeToSystemTimeEx(ctypes.byref(_info(key)), ctypes.byref(l), ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), 'TzSpecificLocalTimeToSystemTimeEx failed')
    return _dt(out).replace(tzinfo=UTC)


def day_of(utc, key):
    """'YYYY-MM-DD': the local date of a moment in zone key."""
    return to_local(utc, key).date().isoformat()


def day_start(day, key):
    """UTC moment the local day begins (12:00 am)."""
    return to_utc(datetime.datetime.combine(datetime.date.fromisoformat(day), datetime.time()), key)


def day_end(day, key):
    """UTC moment the local day is over (12:00 am of the next day)."""
    nxt = datetime.date.fromisoformat(day) + datetime.timedelta(days=1)
    return to_utc(datetime.datetime.combine(nxt, datetime.time()), key)


def next_day(day):
    return (datetime.date.fromisoformat(day) + datetime.timedelta(days=1)).isoformat()


def week_of(utc, key):
    """ISO week 'YYYY-Www' (Monday to Sunday) of a moment in zone key."""
    y, w, _ = to_local(utc, key).date().isocalendar()
    return f'{y}-W{w:02d}'


def week_end(utc, key):
    """UTC moment the local week (Monday 12:00 am to Sunday 11:59 pm) containing utc is over."""
    d = to_local(utc, key).date()
    monday_next = d + datetime.timedelta(days=7 - d.weekday())
    return to_utc(datetime.datetime.combine(monday_next, datetime.time()), key)
