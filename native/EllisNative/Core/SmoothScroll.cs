// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;

namespace Ellis.Core;

/// <summary>
/// Smooth mouse-wheel scrolling for the pages. A WPF ScrollViewer jumps 48 units per wheel notch in one frame, which
/// reads as stutter on a long page (Settings) and next to the old web page, which glided. Here a notch moves a
/// target and the page eases to it, timed by the clock, so it looks the same at any refresh rate.
/// Lists that scroll by row (the scan results, the event log) keep the built-in behaviour.
/// The wheel also no longer changes a closed drop-down list the pointer happens to be over while a page scrolls.
/// </summary>
public static class SmoothScroll
{
    const double Notch = 96;          // units per wheel notch (the built-in step is 48)
    const double Tau = 0.055;         // seconds: how quickly the page closes in on the target

    sealed class State { public double Target, LastSet = double.NaN; public long LastTicks; public bool Running; public EventHandler? Tick; }
    static readonly ConditionalWeakTable<ScrollViewer, State> States = new();

    // One turn of the wheel stays with the area it started in. Settings has small scrolling boxes inside the page
    // (the allowed list, the licence text): without this the page stopped and a box scrolled instead whenever the
    // pointer passed over one mid-scroll, which felt like a glitch. A pause of half a second lets go.
    const double LatchSeconds = 0.5;
    static WeakReference<ScrollViewer>? _latched;
    static long _lastWheel;

    public static void Attach(Window w) => w.PreviewMouseWheel += OnWheel;

    static void OnWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || e.Delta == 0 || Keyboard.Modifiers != ModifierKeys.None) return;
        long nowTicks = System.Diagnostics.Stopwatch.GetTimestamp();
        bool recent = (nowTicks - _lastWheel) / (double)System.Diagnostics.Stopwatch.Frequency < LatchSeconds;
        ScrollViewer? sv = null;
        if (recent && _latched != null && _latched.TryGetTarget(out var held) && held.IsVisible) sv = held;
        if (sv == null)
        {
            sv = Find(e.OriginalSource as DependencyObject, e.Delta, out bool leave);
            if (leave || sv == null) { _latched = null; return; }
            _latched = new WeakReference<ScrollViewer>(sv);
        }
        _lastWheel = nowTicks;
        e.Handled = true;
        var st = States.GetOrCreateValue(sv);
        // start from where the page really is if it is at rest or was moved some other way (scroll bar, keyboard)
        if (!st.Running || double.IsNaN(st.LastSet) || Math.Abs(sv.VerticalOffset - st.LastSet) > 1.5) st.Target = sv.VerticalOffset;
        st.Target = Math.Clamp(st.Target - e.Delta / 120.0 * Notch, 0, sv.ScrollableHeight);
        if (st.Running) return;
        st.Running = true;
        st.LastTicks = System.Diagnostics.Stopwatch.GetTimestamp();
        st.LastSet = sv.VerticalOffset;
        st.Tick = (_, _) => Step(sv, st);
        CompositionTarget.Rendering += st.Tick;
    }

    static void Step(ScrollViewer sv, State st)
    {
        long now = System.Diagnostics.Stopwatch.GetTimestamp();
        double dt = Math.Min(0.1, (now - st.LastTicks) / (double)System.Diagnostics.Stopwatch.Frequency);
        st.LastTicks = now;
        double at = sv.VerticalOffset;
        bool moved = Math.Abs(at - st.LastSet) > 1.5;                      // the user took the scroll bar: let go
        double target = Math.Clamp(st.Target, 0, sv.ScrollableHeight);
        double diff = target - at;
        if (moved || !sv.IsVisible || Math.Abs(diff) < 0.5)
        {
            if (!moved && sv.IsVisible) sv.ScrollToVerticalOffset(target);
            Stop(st);
            return;
        }
        double next = at + diff * (1 - Math.Exp(-dt / Tau));
        // whole screen pixels only: at 125% or 150% scaling a position between pixels makes each line of text and
        // each border round its own way from frame to frame, which shows as shimmer while the page moves
        double px = VisualTreeHelper.GetDpi(sv).DpiScaleY;
        double snapped = Math.Round(next * px) / px;
        if (Math.Abs(snapped - at) < 0.5 / px) snapped = at + Math.Sign(diff) / px;     // always move at least a pixel
        next = Math.Clamp(snapped, 0, sv.ScrollableHeight);
        sv.ScrollToVerticalOffset(next);
        st.LastSet = next;
    }

    static void Stop(State st)
    {
        if (st.Tick != null) CompositionTarget.Rendering -= st.Tick;
        st.Tick = null;
        st.Running = false;
        st.LastSet = double.NaN;
    }

    /// <summary>The nearest scroll area above the pointer that can still move in the wheel's direction.
    /// leave = true: something there handles the wheel itself (a row list, an open drop-down list).</summary>
    static ScrollViewer? Find(DependencyObject? d, int delta, out bool leave)
    {
        leave = false;
        for (; d != null; d = Up(d))
        {
            if (d is ComboBox { IsDropDownOpen: true }) { leave = true; return null; }
            if (d is not ScrollViewer sv || sv.ScrollableHeight < 1) continue;
            if (sv.CanContentScroll) { leave = true; return null; }       // scrolls by row
            double from = States.TryGetValue(sv, out var st) && st.Running ? st.Target : sv.VerticalOffset;
            bool room = delta > 0 ? from > 0.5 : from < sv.ScrollableHeight - 0.5;
            if (room) return sv;
            if (st is { Running: true }) return sv;                       // still gliding to its end: keep the wheel here
        }
        return null;
    }

    static DependencyObject? Up(DependencyObject d)
    {
        if (d is Visual || d is System.Windows.Media.Media3D.Visual3D)
            return VisualTreeHelper.GetParent(d) ?? (d as FrameworkElement)?.Parent ?? (d is Popup ? null : LogicalTreeHelper.GetParent(d));
        return LogicalTreeHelper.GetParent(d) ?? (d as FrameworkContentElement)?.Parent;
    }
}
