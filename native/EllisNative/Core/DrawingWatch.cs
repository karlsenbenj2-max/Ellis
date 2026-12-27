// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Threading;

namespace Ellis.Core;

/// <summary>
/// Notices that WPF has stopped drawing for good. When Windows' own display program (dwm.exe) crashes while anything in a
/// window moves, WPF's drawing thread gives up (github.com/dotnet/wpf/issues/12141): the window stays blank, nothing is
/// reported, and WPF cannot start drawing again in the same program. The engine goes on, but nobody can use Ellis. The only
/// way out is a new Ellis.exe (MainWindow.DrawAnew).
/// </summary>
public static class DrawingWatch
{
    const int Lost = unchecked((int)0x88980406);            // UCEERR_RENDERTHREADFAILURE
    static readonly TimeSpan[] AfterCrash = { TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(20) };
    static readonly TimeSpan EverySoOften = TimeSpan.FromMinutes(1);

    static bool _looking, _told;
    static int _reports;
    static Action? _dead;

    /// <summary>Is this WPF saying that its drawing has ended?</summary>
    public static bool Ended(Exception? ex)
    {
        for (; ex != null; ex = ex.InnerException)
            if (ex.HResult == Lost || ex.StackTrace?.Contains("NotifyPartitionIsZombie") == true) return true;
        return false;
    }

    /// <summary>For the application's handler of errors. True when it was this one, which is then dealt with. WPF reports it
    /// again and again, many times a second, while the user tries to do something with the window: it is logged once.</summary>
    public static bool Heard(Exception ex)
    {
        if (!Ended(ex)) return false;
        if (_looking) { _reports++; return true; }
        if (!_told) App.LogUi("drawing has ended", ex);
        Tell();
        return true;
    }

    /// <summary>
    /// Whether WPF still draws. It says so only when a window that is shown changes its size, so this does that with a tiny
    /// one far outside the screen, which takes about ten milliseconds.
    /// </summary>
    public static bool Works()
    {
        if (_looking) return true;
        _looking = true;
        _reports = 0;
        try
        {
            using var h = new HwndSource(new HwndSourceParameters("Ellis drawing")
            {
                WindowStyle = unchecked((int)0x80000000),           // WS_POPUP
                ExtendedWindowStyle = 0x08000080,                   // never active, not in the taskbar or Alt+Tab
                PositionX = -30000, PositionY = -30000, Width = 2, Height = 2,
            });
            h.RootVisual = new Border();
            SetWindowPos(h.Handle, IntPtr.Zero, 0, 0, 0, 0, 0x57);  // shown, in the same place and size
            for (int i = 0; i < 3; i++) SetWindowPos(h.Handle, IntPtr.Zero, 0, 0, 3 + i, 3, 0x16);
        }
        catch (Exception ex) when (Ended(ex)) { _reports++; }
        finally { _looking = false; }
        return _reports == 0;
    }

    /// <summary>Calls dead (once) when the drawing has ended.</summary>
    public static void Watch(Window w, Action dead)
    {
        _dead = dead;
        var timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = EverySoOften };
        timer.Tick += (_, _) => { if (Motion.Seen) Look(); };       // not behind a game
        timer.Start();
        w.Activated += (_, _) => w.Dispatcher.BeginInvoke(Look, DispatcherPriority.Background);
    }

    /// <summary>dwm.exe has been started again. It needs a moment, and it may crash once more.</summary>
    public static void DisplayCameBack()
    {
        foreach (var t in AfterCrash)
        {
            var once = new DispatcherTimer { Interval = t };
            once.Tick += (_, _) => { once.Stop(); Look(); };
            once.Start();
        }
    }

    static void Look()
    {
        if (_dead == null || _told || Works()) return;
        App.LogUi("drawing has ended", new InvalidOperationException("WPF does not draw any more"));
        Tell();
    }

    static void Tell()
    {
        if (_told || _dead == null) return;
        _told = true;
        Dispatcher.CurrentDispatcher.BeginInvoke(_dead);
    }

    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
}
