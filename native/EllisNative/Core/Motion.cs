// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace Ellis.Core;

/// <summary>
/// Animations that never end stand still while nobody can see them. Windows tells a window when it is minimised, but not
/// when a game or another window covers it, and WPF goes on drawing: about a tenth of a processor core, and the graphics
/// card as well, for nothing.
/// </summary>
public static class Motion
{
    /// <summary>Can any part of the main window be seen? True until Watch has looked, so that Setup and the tests move.</summary>
    public static bool Seen { get; private set; } = true;
    public static event Action? Changed;

    sealed record Item(WeakReference<AnimationClock> Clock, WeakReference<UIElement> Owner);
    static readonly List<Item> Loops = new();
    const int FramesPerSecond = 30, EveryMs = 700, Across = 12, Down = 8;

    /// <summary>Starts an animation without an end. It stands still while its owner is not shown or the window cannot be seen.</summary>
    public static void Loop(IAnimatable what, DependencyProperty property, AnimationTimeline animation, UIElement owner)
    {
        Timeline.SetDesiredFrameRate(animation, FramesPerSecond);
        var clock = (AnimationClock)animation.CreateClock();
        what.ApplyAnimationClock(property, clock);
        Loops.Add(new Item(new(clock), new(owner)));
        owner.IsVisibleChanged -= OwnerChanged;
        owner.IsVisibleChanged += OwnerChanged;
        Refresh();
    }

    static void OwnerChanged(object sender, DependencyPropertyChangedEventArgs e) => Refresh();

    static void Refresh()
    {
        Loops.RemoveAll(x => !x.Clock.TryGetTarget(out _) || !x.Owner.TryGetTarget(out _));
        foreach (var x in Loops)
        {
            if (!x.Clock.TryGetTarget(out var clock) || !x.Owner.TryGetTarget(out var owner) || clock.Controller == null) continue;
            if (Seen && owner.IsVisible) clock.Controller.Resume(); else clock.Controller.Pause();
        }
    }

    public static void Set(bool seen)
    {
        if (seen == Seen) return;
        Seen = seen;
        Refresh();
        Changed?.Invoke();
    }

    /// <summary>Keeps Seen right for this window. Looks again and again only while the window is open and not minimised.</summary>
    public static void Watch(Window w)
    {
        var timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(EveryMs) };
        void Look()
        {
            bool open = w.IsVisible && w.WindowState != WindowState.Minimized;
            if (open) timer.Start(); else timer.Stop();
            Set(open && (w.IsActive || Uncovered(new WindowInteropHelper(w).Handle)));
        }
        timer.Tick += (_, _) => Look();
        w.Activated += (_, _) => Look();
        w.StateChanged += (_, _) => Look();
        w.IsVisibleChanged += (_, _) => Look();
        Look();
    }

    /// <summary>Is a window of this program the top one at any of about a hundred places spread over this window?</summary>
    static bool Uncovered(IntPtr window)
    {
        if (window == IntPtr.Zero || !GetWindowRect(window, out var r)) return true;
        for (int y = 0; y < Down; y++)
            for (int x = 0; x < Across; x++)
            {
                var top = WindowFromPoint(new Spot
                {
                    X = r.Left + (int)((r.Right - r.Left) * (x + 0.5) / Across),
                    Y = r.Top + (int)((r.Bottom - r.Top) * (y + 0.5) / Down),
                });
                if (top != IntPtr.Zero && GetWindowThreadProcessId(top, out int pid) != 0 && pid == Environment.ProcessId) return true;
            }
        return false;
    }

    [StructLayout(LayoutKind.Sequential)] struct Spot { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] struct Box { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(Spot p);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out Box r);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out int pid);
}
