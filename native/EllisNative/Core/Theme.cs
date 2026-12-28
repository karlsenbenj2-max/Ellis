// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace Ellis.Core;

/// <summary>
/// The two looks from style.css as brush resources: Modern (dark, compact; the default) and Legacy (the paper look,
/// light or dark following Windows). XAML uses {DynamicResource Ink} etc., so switching repaints everything.
/// </summary>
public static class Theme
{
    public static string Current { get; private set; } = "";
    public static bool IsModern => Current != "legacy";
    public static event Action? Changed;

    static readonly Dictionary<string, string> Modern = new()
    {
        ["Side"] = "#0d0f11", ["Paper"] = "#131518", ["Surface"] = "#1a1d21", ["Raised"] = "#23272c", ["Raised2"] = "#2c3137",
        ["Ink"] = "#eceff2", ["Ink2"] = "#aab3bc", ["Ink3"] = "#87919b",
        ["Line"] = "#2b3036", ["Line2"] = "#24292e", ["Line3"] = "#424a53",
        ["Rust"] = "#ff7a2f", ["RustHover"] = "#ff9152", ["OnRust"] = "#160d06",
        ["Hover"] = "#1d2125", ["Sel"] = "#33251b", ["SelLine"] = "#5c3b22", ["Backdrop"] = "#B8050607",
        ["Ok"] = "#4cd295", ["Critical"] = "#ff6b63", ["High"] = "#ffa24a", ["Medium"] = "#f2c94c", ["Low"] = "#4cd295", ["Info"] = "#93a0ab",
        ["Logo"] = "#d9532c",
    };
    static readonly Dictionary<string, string> LegacyLight = new()
    {
        ["Side"] = "#efece5", ["Paper"] = "#f6f4ef", ["Surface"] = "#fbfaf7", ["Raised"] = "#efece5", ["Raised2"] = "#e2dcd1",
        ["Ink"] = "#1d1d1b", ["Ink2"] = "#5c5a55", ["Ink3"] = "#8a877f",
        ["Line"] = "#dcd8cf", ["Line2"] = "#e8e4dc", ["Line3"] = "#cfcac0",
        ["Rust"] = "#b4471f", ["RustHover"] = "#9a3b18", ["OnRust"] = "#ffffff",
        ["Hover"] = "#efece5", ["Sel"] = "#ebe2d6", ["SelLine"] = "#d9c6b2", ["Backdrop"] = "#471d1d1b",
        ["Ok"] = "#4f6b4a", ["Critical"] = "#b3261e", ["High"] = "#c2610c", ["Medium"] = "#a68a00", ["Low"] = "#4f6b4a", ["Info"] = "#5c5a55",
        ["Logo"] = "#d9532c",
    };
    static readonly Dictionary<string, string> LegacyDark = new()
    {
        ["Side"] = "#161513", ["Paper"] = "#1b1a18", ["Surface"] = "#222120", ["Raised"] = "#282724", ["Raised2"] = "#2f2e2b",
        ["Ink"] = "#e9e6df", ["Ink2"] = "#aba79e", ["Ink3"] = "#7f7b73",
        ["Line"] = "#34322e", ["Line2"] = "#2b2a27", ["Line3"] = "#45423d",
        ["Rust"] = "#d0643a", ["RustHover"] = "#de7a52", ["OnRust"] = "#1b1a18",
        ["Hover"] = "#282724", ["Sel"] = "#3a2c24", ["SelLine"] = "#5a3e2e", ["Backdrop"] = "#73000000",
        ["Ok"] = "#8fae86", ["Critical"] = "#e5584f", ["High"] = "#e0893f", ["Medium"] = "#cdb23a", ["Low"] = "#8fae86", ["Info"] = "#aba79e",
        ["Logo"] = "#d9532c",
    };

    /// <summary>Applies "modern" or "legacy"; anything else means Modern, as in applyTheme().</summary>
#if DEBUG
    public static bool? DarkForPictures;
#endif
    public static void Apply(string? t)
    {
        var v = t == "legacy" ? "legacy" : "modern";
#if DEBUG
        bool dark = DarkForPictures ?? WindowsDark();
#else
        bool dark = WindowsDark();
#endif
        var key = v + (v == "legacy" && dark ? "-dark" : "");
        if (key == _appliedKey) return;
        _appliedKey = key;
        Current = v;
        var pal = v == "modern" ? Modern : dark ? LegacyDark : LegacyLight;
        var res = Application.Current.Resources;
        foreach (var (k, hex) in pal)
        {
            var c = (Color)ColorConverter.ConvertFromString(hex);
            var b = new SolidColorBrush(c); b.Freeze();
            res[k] = b;
            res[k + "Color"] = c;
        }
        // tints used for hovers and badges
        Tint(res, "RustSoft", pal["Rust"], 0x22);
        foreach (var k in new[] { "Critical", "High", "Medium", "Ok", "Info" }) Tint(res, k + "Soft", pal[k], 0x22);
        Changed?.Invoke();
    }
    static string _appliedKey = "";

    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    /// <summary>Makes the window's title bar part of the app: Windows still draws it (so dragging, snapping and the
    /// three buttons work as everywhere else), but in the app's own background, text and border colours instead of
    /// the system's. The colours need Windows 11; Windows 10 gets its dark title bar for a dark theme and is
    /// otherwise left as it is. Call again when the theme changes.</summary>
    public static void TitleBar(Window w)
    {
        try
        {
            var h = new System.Windows.Interop.WindowInteropHelper(w).Handle;
            if (h == IntPtr.Zero) return;
            var res = Application.Current.Resources;
            if (res["SideColor"] is not Color paper || res["InkColor"] is not Color ink || res["Line2Color"] is not Color line) return;
            int Ref(Color c) => c.R | (c.G << 8) | (c.B << 16);                    // COLORREF is 0x00BBGGRR
            int dark = (paper.R + paper.G + paper.B) / 3 < 128 ? 1 : 0;
            DwmSetWindowAttribute(h, 20, ref dark, sizeof(int));                   // DWMWA_USE_IMMERSIVE_DARK_MODE
            int c = Ref(paper); DwmSetWindowAttribute(h, 35, ref c, sizeof(int));  // DWMWA_CAPTION_COLOR
            int t = Ref(ink); DwmSetWindowAttribute(h, 36, ref t, sizeof(int));    // DWMWA_TEXT_COLOR
            int b = Ref(line); DwmSetWindowAttribute(h, 34, ref b, sizeof(int));   // DWMWA_BORDER_COLOR
        }
        catch { }                                                                  // purely cosmetic: never stop the app for it
    }

    static void Tint(ResourceDictionary res, string key, string hex, byte a)
    {
        var c = (Color)ColorConverter.ConvertFromString(hex);
        c.A = a;
        var b = new SolidColorBrush(c); b.Freeze();
        res[key] = b;
    }

    public static Brush Brush(string key) => Application.Current.Resources[key] as Brush ?? Brushes.Gray;
    public static Color Color(string key) => Application.Current.Resources[key + "Color"] is Color c ? c : Colors.Gray;

    public static bool WindowsDark()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return k?.GetValue("AppsUseLightTheme") is int i && i == 0;
        }
        catch { return false; }
    }

    /// <summary>Call when Windows switches light/dark (Legacy follows it).</summary>
    public static void Reapply() { var c = Current; _appliedKey = ""; Apply(c); }
}
