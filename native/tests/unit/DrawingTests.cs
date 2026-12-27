// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using Ellis.Core;

/// <summary>
/// WPF's drawing ends for good, as after a crash of dwm.exe. WPF asks dwm.exe (DwmFlush) when it may draw the next picture,
/// and gives up on an answer that it does not know. In this process that question is answered here. Runs on its own, because
/// nothing can be drawn afterwards. Its window is far outside the screen.
/// </summary>
static class DrawingTests
{
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate int Answer();
    [DllImport("kernel32.dll")] static extern bool VirtualProtect(IntPtr a, nuint n, uint p, out uint old);
    static volatile bool _broken;
    static readonly Answer Mine = () => { if (_broken) return unchecked((int)0xD0000701); Thread.Sleep(8); return 0; };

    static void AnswerForDwm()
    {
        var f = NativeLibrary.GetExport(NativeLibrary.Load("dwmapi.dll"), "DwmFlush");
        var jump = new byte[] { 0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xe0 };
        BitConverter.GetBytes(Marshal.GetFunctionPointerForDelegate(Mine).ToInt64()).CopyTo(jump, 2);
        VirtualProtect(f, 12, 0x40, out var before);
        Marshal.Copy(jump, 0, f, 12);
        VirtualProtect(f, 12, before, out _);
    }

    public static void Run(Application app, Action<string, bool, object> check)
    {
        int other = 0, dead = 0;
        app.DispatcherUnhandledException += (_, e) => { if (!DrawingWatch.Heard(e.Exception)) other++; e.Handled = true; };
        AnswerForDwm();
        var square = new Rectangle { Width = 20, Height = 20, Fill = Brushes.Red };
        var w = new Window { WindowStyle = WindowStyle.None, ShowActivated = false, ShowInTaskbar = false, Left = -20000, Top = -20000, Width = 60, Height = 60, Content = square };
        w.Show();
        square.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromSeconds(1)) { RepeatBehavior = RepeatBehavior.Forever });
        Program.Pump(1000);
        check("drawing works", DrawingWatch.Works() && DrawingWatch.Works(), null);
        DrawingWatch.Watch(w, () => dead++);
        DrawingWatch.DisplayCameBack();
        Program.Pump(4000);
        check("dwm.exe came back and drawing goes on: Ellis stays", dead == 0, dead);

        _broken = true;
        Program.Pump(1000);
        _broken = false;                                                    // dwm.exe is there again
        int frames = 0;
        CompositionTarget.Rendering += (_, _) => frames++;
        Program.Pump(1000);
        if (frames > 5) { Console.WriteLine("SKIP  this PC does not ask dwm.exe, so its drawing went on (" + frames + ")"); return; }
        check("nothing was reported by WPF itself", dead == 0 && other == 0, dead + ", " + other);
        check("drawing has ended", !DrawingWatch.Works(), null);
        DrawingWatch.DisplayCameBack();
        Program.Pump(4000);
        check("Ellis hears of it", dead == 1, dead);
        w.Width = 70; w.Width = 80;                                         // now WPF reports it again and again
        Program.Pump(500);
        check("... once", dead == 1 && other == 0, dead + ", " + other);
        check("other errors are not taken for it", !DrawingWatch.Ended(new COMException("x", unchecked((int)0x80004005))) && !DrawingWatch.Ended(null)
            && DrawingWatch.Ended(new InvalidOperationException("x", new COMException("y", unchecked((int)0x88980406)))), null);
    }
}
