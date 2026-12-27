// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace Ellis.Core;

/// <summary>
/// The icon beside the clock, with its menu and its notifications. Made with Windows' own functions: the ready-made one is
/// in Windows Forms, which took about 40 MB of memory for this one icon for as long as Ellis ran.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    /// <summary>One line of the menu; Text null is a separator. The menu is asked for each time it opens.</summary>
    public sealed record Item(string? Text, Action? Click = null, bool Bold = false);

    readonly HwndSource _window;
    readonly Func<IReadOnlyList<Item>> _menu;
    readonly Action _open;
    readonly bool _visible;
    readonly uint _taskbarMade = RegisterWindowMessageW("TaskbarCreated");
    DispatcherTimer? _again;
    IntPtr _icon;
    string _text = "";
    bool _there, _gone;

    /// <summary>visible: false makes no icon and shows nothing (for the tests).</summary>
    public TrayIcon(Action open, Func<IReadOnlyList<Item>> menu, bool visible = true)
    {
        (_open, _menu, _visible) = (open, menu, visible);
        // Never shown. A real window and not a message-only one: only those hear that the taskbar was made anew.
        _window = new HwndSource(new HwndSourceParameters("Ellis tray") { WindowStyle = unchecked((int)0x80000000), ExtendedWindowStyle = 0x80, Width = 0, Height = 0 });
        _window.AddHook(Heard);
    }

    public void Set(Color colour, string text)
    {
        if (_gone) return;
        var old = _icon;
        _icon = Draw(32, colour);
        _text = text;
        Tell();
        if (old != IntPtr.Zero) DestroyIcon(old);
    }

    /// <summary>A Windows notification that comes from the icon.</summary>
    public void Notify(string title, string text, bool warning)
    {
        if (!_there) return;
        var d = Data(0x10 /* NIF_INFO */);
        (d.InfoTitle, d.Info, d.InfoFlags) = (Cut(title, 63), Cut(text, 255), warning ? 2u : 0u);
        Shell_NotifyIconW(1 /* NIM_MODIFY */, ref d);
    }

    static string Cut(string s, int most) => s.Length <= most ? s : s[..(most - 3)] + "...";

    NotifyData Data(uint flags) => new()
    {
        Size = (uint)Marshal.SizeOf<NotifyData>(),
        Window = _window.Handle,
        // Windows remembers by the program's path and this number whether the user wants to see the icon at all times.
        // It is the number that the icon had before, too.
        Id = 1,
        Flags = flags, Message = Callback, Icon = _icon, Tip = Cut(_text, 127), Info = "", InfoTitle = "",
    };

    /// <summary>Gives Windows the icon and its text, and adds it if it is not there. Right after signing in the taskbar may not
    /// be ready yet, so this tries again until it is.</summary>
    void Tell()
    {
        if (!_visible || _gone || _icon == IntPtr.Zero) return;
        var d = Data(0x1 | 0x2 | 0x4 | 0x80);          // message, icon, text, and show the text
        if (_there && Shell_NotifyIconW(1, ref d)) return;
        _there = Shell_NotifyIconW(0 /* NIM_ADD */, ref d) || Shell_NotifyIconW(1, ref d);
        if (_there)
        {
            _again?.Stop();
            d.Version = 4;
            Shell_NotifyIconW(4 /* NIM_SETVERSION */, ref d);
            return;
        }
        if (_again == null)
        {
            _again = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
            _again.Tick += (_, _) => Tell();
        }
        _again.Start();
    }

    IntPtr Heard(IntPtr hwnd, int msg, IntPtr w, IntPtr l, ref bool handled)
    {
        if (msg == (int)_taskbarMade && _taskbarMade != 0) { _there = false; Tell(); }
        else if (msg == 0x031E /* WM_DWMCOMPOSITIONCHANGED */) DrawingWatch.DisplayCameBack();
        else if (msg == Callback)
        {
            handled = true;
            switch ((int)((long)l & 0xffff))
            {
                case 0x400 or 0x401: _open(); break;            // a click, or Enter or the space bar
                case 0x7b: ShowMenu((short)((long)w & 0xffff), (short)(((long)w >> 16) & 0xffff)); break;     // a right click, or the menu key
            }
        }
        return IntPtr.Zero;
    }

    void ShowMenu(int x, int y)
    {
        var items = _menu();
        var menu = CreatePopupMenu();
        if (menu == IntPtr.Zero) return;
        int picked;
        try
        {
            for (int i = 0; i < items.Count; i++)
            {
                if (items[i].Text is not { } text) { AppendMenuW(menu, 0x800, 0, null); continue; }
                AppendMenuW(menu, 0, (nuint)(i + 1), text.Replace("&", "&&"));
                if (items[i].Bold) SetMenuDefaultItem(menu, (uint)(i + 1), 0);
            }
            SetForegroundWindow(_window.Handle);                // otherwise the menu stays open when the user clicks elsewhere
            picked = TrackPopupMenuEx(menu, 0x100 | 0x2 | 0x80, x, y, _window.Handle, IntPtr.Zero);      // tell which one; both mouse buttons; no messages
            PostMessageW(_window.Handle, 0, 0, 0);
        }
        finally { DestroyMenu(menu); }
        if (picked > 0 && picked <= items.Count && !_gone) items[picked - 1].Click?.Invoke();
    }

    public void Dispose()
    {
        if (_gone) return;
        _gone = true;
        _again?.Stop();
        if (_there) { var d = Data(0); Shell_NotifyIconW(2 /* NIM_DELETE */, ref d); }
        _there = false;
        _window.Dispose();
        if (_icon != IntPtr.Zero) DestroyIcon(_icon);
        _icon = IntPtr.Zero;
    }

    /// <summary>The logo in the colour of the protection: a white tick on a rounded tile (24 units wide, like mark.svg).</summary>
    public static BitmapSource Picture(int size, Color colour)
    {
        var v = new DrawingVisual();
        using (var dc = v.RenderOpen())
        {
            dc.PushTransform(new ScaleTransform(size / 24.0, size / 24.0));
            dc.DrawRoundedRectangle(new SolidColorBrush(colour), null, new Rect(0.96, 0.96, 22.08, 22.08), 3.5, 3.5);
            var pen = new Pen(Brushes.White, 2.4) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round };
            dc.DrawGeometry(null, pen, Geometry.Parse("M8.1 12.1 10.85 14.85 15.9 9.15"));
        }
        var b = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
        b.Render(v);
        return new FormatConvertedBitmap(b, PixelFormats.Bgra32, null, 0);
    }

    static IntPtr Draw(int size, Color colour)
    {
        var bits = new byte[size * size * 4];
        Picture(size, colour).CopyPixels(bits, size * 4, 0);
        var i = new IconInfo { IsIcon = true, Mask = CreateBitmap(size, size, 1, 1, new byte[(size + 15) / 16 * 2 * size]), Colour = CreateBitmap(size, size, 1, 32, bits) };
        try { return CreateIconIndirect(ref i); }
        finally { DeleteObject(i.Mask); DeleteObject(i.Colour); }
    }

    const int Callback = 0x8000 + 0x45;         // WM_APP + a number of its own

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct NotifyData
    {
        public uint Size;
        public IntPtr Window;
        public uint Id, Flags, Message;
        public IntPtr Icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Tip;
        public uint State, StateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Info;
        public uint Version;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string InfoTitle;
        public uint InfoFlags;
        public Guid Guid;
        public IntPtr BalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IconInfo { [MarshalAs(UnmanagedType.Bool)] public bool IsIcon; public uint X, Y; public IntPtr Mask, Colour; }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] static extern bool Shell_NotifyIconW(uint what, ref NotifyData d);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] static extern uint RegisterWindowMessageW(string name);
    [DllImport("user32.dll")] static extern IntPtr CreatePopupMenu();
    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] static extern bool AppendMenuW(IntPtr menu, uint flags, nuint id, string? text);
    [DllImport("user32.dll")] static extern bool SetMenuDefaultItem(IntPtr menu, uint item, uint byPosition);
    [DllImport("user32.dll")] static extern int TrackPopupMenuEx(IntPtr menu, uint flags, int x, int y, IntPtr window, IntPtr except);
    [DllImport("user32.dll")] static extern bool DestroyMenu(IntPtr menu);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll", ExactSpelling = true)] static extern bool PostMessageW(IntPtr window, uint msg, nint w, nint l);
    [DllImport("user32.dll")] static extern IntPtr CreateIconIndirect(ref IconInfo i);
    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr icon);
    [DllImport("gdi32.dll")] static extern IntPtr CreateBitmap(int w, int h, uint planes, uint bitsPerPixel, byte[] bits);
    [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr o);
}
