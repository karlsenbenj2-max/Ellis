// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
using System.Text;

namespace Ellis.Core;

/// <summary>
/// The end of a Windows session (shutdown, restart, sign-out). Windows first asks every program whether it may end
/// (WM_QUERYENDSESSION) and tells them afterwards whether it does (WM_ENDSESSION): another program can still stop it,
/// and the user can press Cancel. WPF closes the application at the question already, so after a cancelled shutdown
/// Windows went on without Ellis and without its protection. This answers "yes, go on" in WPF's place and closes Ellis
/// only when the session really ends.
/// </summary>
public static class SessionEnd
{
    const int GWLP_WNDPROC = -4;
    const uint WM_QUERYENDSESSION = 0x0011, WM_ENDSESSION = 0x0016;

    delegate IntPtr WndProc(IntPtr h, uint msg, IntPtr w, IntPtr l);
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumThreadWindows(uint thread, EnumProc f, IntPtr l);
    [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int max);
    [DllImport("user32.dll")] static extern IntPtr SetWindowLongPtrW(IntPtr h, int index, IntPtr v);
    [DllImport("user32.dll")] static extern IntPtr GetWindowLongPtrW(IntPtr h, int index);
    [DllImport("user32.dll")] static extern IntPtr CallWindowProcW(IntPtr prev, IntPtr h, uint msg, IntPtr w, IntPtr l);

    static readonly List<WndProc> Kept = new();          // Windows holds only a pointer: these must not be collected
    static bool _ended;

    /// <summary>Call on the UI thread once the application runs. WPF listens on a hidden window of its own, which it
    /// gives nobody; it is one of this thread's few top-level windows then, and all of WPF's are treated alike.</summary>
    public static void Watch(Action ending)
    {
        var found = new List<IntPtr>();
        EnumThreadWindows(GetCurrentThreadId(), (h, _) =>
        {
            var name = new StringBuilder(256);
            GetClassNameW(h, name, name.Capacity);
            if (name.ToString().StartsWith("HwndWrapper[", StringComparison.Ordinal)) found.Add(h);
            return true;
        }, IntPtr.Zero);
        foreach (var h in found)
        {
            var before = GetWindowLongPtrW(h, GWLP_WNDPROC);
            if (before == IntPtr.Zero) continue;
            WndProc mine = (hh, msg, w, l) =>
            {
                if (msg == WM_QUERYENDSESSION) return 1;
                if (msg == WM_ENDSESSION)
                {
                    if (w != IntPtr.Zero && !_ended)
                    {
                        _ended = true;
                        try { ending(); } catch (Exception ex) { App.LogUi("session end", ex); }
                    }
                    return 0;
                }
                return CallWindowProcW(before, hh, msg, w, l);
            };
            Kept.Add(mine);
            SetWindowLongPtrW(h, GWLP_WNDPROC, Marshal.GetFunctionPointerForDelegate(mine));
        }
    }
}
