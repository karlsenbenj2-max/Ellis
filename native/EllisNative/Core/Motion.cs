// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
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
    public static void Loop(IAnimatable what, DependencyProperty property, AnimationTimeline animation, UIElement owner, int framesPerSecond = FramesPerSecond)
    {
        Timeline.SetDesiredFrameRate(animation, framesPerSecond);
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
        if (seen) UseGraphicsCard(true);
        Refresh();
        Changed?.Invoke();
        TidyLater();
    }

    /// <summary>How long after the window went out of sight its memory is tidied up, and how often after that.</summary>
    static TimeSpan _tidyAfter = TimeSpan.FromMinutes(1), _tidyEvery = TimeSpan.FromMinutes(10);
    const long TidyWorth = 16L << 20;
    static DispatcherTimer? _tidy;
    static long _tidied;
    static bool _letGo;

    /// <summary>Something large that .NET does not count itself (pictures) is not needed any more: the next tidying is worth it.</summary>
    public static void LetGo() => _letGo = true;

    /// <summary>
    /// .NET keeps the memory of things that are long gone until it needs room, and on a PC with a large processor cache that
    /// is after 100 MB or more. While nobody can see the window it is given back to Windows. That takes a few hundredths of a
    /// second, in which the window stands still.
    /// </summary>
    static void TidyLater()
    {
        _tidy?.Stop();
        if (Seen) return;
        if (_tidy == null)
        {
            _tidy = new DispatcherTimer(DispatcherPriority.Background);
            _tidy.Tick += (_, _) => { _tidy.Interval = _tidyEvery; UseGraphicsCard(false); Tidy(); };
        }
        _tidy.Interval = _tidyAfter;
        _tidy.Start();
    }

    /// <summary>
    /// The driver of the graphics card keeps 60 to 100 MB in every program that draws with it, also while there is nothing
    /// to draw. Out of sight Ellis draws without the card; it takes the card back at once when the window can be seen again
    /// (about 20 ms, and the picture stays as it is meanwhile).
    /// </summary>
    static void UseGraphicsCard(bool on)
    {
        var mode = on ? RenderMode.Default : RenderMode.SoftwareOnly;
        if (RenderOptions.ProcessRenderMode == mode) return;
        RenderOptions.ProcessRenderMode = mode;
        if (on) return;
        // WPF gives up what it has on the card only when it draws again, and for a hidden window it draws nothing by itself
        int left = 10;
        void Frame(object? sender, EventArgs e) { if (--left <= 0) CompositionTarget.Rendering -= Frame; }
        CompositionTarget.Rendering += Frame;
    }

    static void Tidy()
    {
        long made = GC.GetTotalAllocatedBytes();
        if (made - _tidied < TidyWorth && !_letGo) return;             // next to nothing has come together since the last time
        _letGo = false;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, true, true);
        _tidied = GC.GetTotalAllocatedBytes();
    }

    /// <summary>Keeps Seen right for this window. Looks again and again only while the window is open and not minimised.</summary>
    public static void Watch(Window w)
    {
        var timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(EveryMs) };
        void Look()
        {
            bool open = w.IsVisible && w.WindowState != WindowState.Minimized;
            if (open) timer.Start(); else timer.Stop();
            Set(open && CanBeSeen(new WindowInteropHelper(w).Handle));
        }
        timer.Tick += (_, _) => Look();
        w.Activated += (_, _) => Look();
        w.StateChanged += (_, _) => Look();
        w.IsVisibleChanged += (_, _) => Look();
        Look();
    }

    /// <summary>
    /// Asks Windows, not Window.IsActive: when Ellis starts behind a game, Windows keeps the game in front, and WPF still says
    /// that the window is active, until somebody has used it.
    /// </summary>
    static bool CanBeSeen(IntPtr window) => (window != IntPtr.Zero && GetForegroundWindow() == window) || Uncovered(window);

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
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(Spot p);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out Box r);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out int pid);
}
