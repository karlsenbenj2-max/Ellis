// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Threading;

namespace Ellis.Core;

/// <summary>
/// Akari, the figure for who wants her in the window: which animation plays and the one-line label under her. Port of B, buddyTick, buddySay
/// and buddyIdleSay. Order: an alarm beats a running job, a running job beats "something to look at", and that
/// beats resting. With Windows animations turned off she shows her still frame.
/// </summary>
public static class Buddy
{
    public const int BurstMs = 3200, ReviewMs = 4800;
    static DateTime _alarmUntil, _reviewUntil, _hopUntil;
    static DispatcherTimer? _timer;
    public static string Clip { get; private set; } = "";
    public static bool Hopping { get; private set; }
    public static string SayText { get; private set; } = "";
    public static string SayKey { get; private set; } = "";
    static DateTime _lastProgSay;

    public static event Action? Changed;

    /// <summary>Whether she is to be seen: in the menu, on the scan screen and in the opening. Off unless somebody switches her on.</summary>
    public static bool Shown { get; private set; }
    public static event Action? ShownChanged;

    /// <summary>Follows the setting, also while it waits to be applied.</summary>
    public static void Look(bool shown)
    {
        if (shown == Shown) return;
        Shown = shown;
        ShownChanged?.Invoke();
    }

    public static bool ReducedMotion => !SystemParameters.ClientAreaAnimation;

    public static void Alarm() { _alarmUntil = DateTime.UtcNow.AddMilliseconds(BurstMs); Tick(); }
    public static void Review(int ms) { var t = DateTime.UtcNow.AddMilliseconds(ms); if (t > _reviewUntil) _reviewUntil = t; Tick(); }
    public static void Hop() { if (!ReducedMotion) _hopUntil = DateTime.UtcNow.AddMilliseconds(160); Tick(); }

    public static void Tick()
    {
        _timer?.Stop();
        var now = DateTime.UtcNow;
        string clip = "focus"; TimeSpan? next = null;
        var s = Store.I;
        if (ReducedMotion) clip = "still";
        else if (now < _alarmUntil) { clip = "burst"; next = _alarmUntil - now; }
        else if (s.Scanning || s.Checking) clip = "scan";
        else if (now < _reviewUntil) { clip = "review"; next = _reviewUntil - now; }
        bool hop = now < _hopUntil;
        if (hop) next = next == null ? _hopUntil - now : (next < _hopUntil - now ? next : _hopUntil - now);
        bool changed = clip != Clip || hop != Hopping;
        Clip = clip; Hopping = hop;
        if (changed) Changed?.Invoke();
        if (next != null)
        {
            _timer ??= new DispatcherTimer(DispatcherPriority.Background);
            _timer.Tick -= OnTimer; _timer.Tick += OnTimer;
            var ms = Math.Max(16, next.Value.TotalMilliseconds);
            _timer.Interval = TimeSpan.FromMilliseconds(ms);
            _timer.Start();
        }
    }
    static void OnTimer(object? sender, EventArgs e) { _timer?.Stop(); Tick(); }

    /// <summary>key = the state; the text only changes when the key does (scan progress refreshes at most every 2 s).</summary>
    public static void Say(string key, string text)
    {
        if (key == SayKey && !(key == "scan" && (DateTime.UtcNow - _lastProgSay).TotalMilliseconds > 2000)) return;
        if (key == "scan") _lastProgSay = DateTime.UtcNow;
        SayKey = key;
        if (text != SayText) { SayText = text; Changed?.Invoke(); }
    }

    public static void ResetSay() => SayKey = "";

    public static void IdleSay()
    {
        var st = Store.I.State;
        if (st == null) return;
        if (Store.I.Scanning || Store.I.Checking) return;
        if (SayKey == "result") return;
        if (Store.I.Lost && !Store.I.EngineGone) Say("off", "Ellis is not answering");
        else if (J.Bool(st, "realtime_on")) Say("watch", "Watching your downloads");
        else Say("off", "Real-time protection is off");
    }
}
