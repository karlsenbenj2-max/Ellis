// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace Ellis.Core;

/// <summary>
/// The looks as brush resources: Glass (see-through cards over a soft light; the default), Modern (dark, compact) and Legacy (the
/// paper look, light or dark following Windows). Modern and Glass come in the colours of Accents; Legacy keeps its own. XAML uses
/// {DynamicResource Ink} etc., so switching repaints everything.
/// What lies under what: Ground (windows and whole pages), Side and Surface on it, Raised on those. Float and Sheet are for what
/// covers other text (lists that drop down, notices, questions): never see-through. Bare is for what only needs a colour of its own
/// where the ground has none.
/// </summary>
public static class Theme
{
    /// <summary>The look of a new Ellis and of Setup, and of settings that name none (protect.DEFAULTS says the same).</summary>
    public const string Usual = "glass";
    public static string Current { get; private set; } = "";
    public static string Accent { get; private set; } = "";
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
    static readonly Dictionary<string, string> Glass = new()
    {
        ["Side"] = "#40000000", ["Paper"] = "#38000000", ["Surface"] = "#80222731", ["Raised"] = "#14ffffff", ["Raised2"] = "#24ffffff",
        ["Ink"] = "#f6f8fb", ["Ink2"] = "#ccd3dc", ["Ink3"] = "#b1bac5",
        ["Line"] = "#24ffffff", ["Line2"] = "#17ffffff", ["Line3"] = "#4dffffff",
        ["Hover"] = "#12ffffff", ["Backdrop"] = "#99050608",
        ["Ok"] = "#5fe0a6", ["Critical"] = "#ff8f89", ["High"] = "#ffb066", ["Medium"] = "#f7d368", ["Low"] = "#5fe0a6", ["Info"] = "#b1bcc8",
        ["Logo"] = "#d9532c", ["Float"] = "#23272f", ["Sheet"] = "#1d2027", ["Bare"] = "#00000000", ["Caption"] = "#0f1015",
    };

    /// <summary>The colour of the main button, the open page and links. Red, orange, yellow and green otherwise only mean risk, so
    /// besides Ellis's own orange there is none of these. light: the second colour of the light behind Glass.</summary>
    public static readonly (string key, string name, string rust, string hover, string on, string light)[] Accents =
    {
        ("ember", "Ember", "#ff7a2f", "#ff9152", "#160d06", "#8b3fd9"),
        ("ocean", "Ocean", "#4ea6ff", "#7cbdff", "#04101f", "#1fb5c9"),
        ("violet", "Violet", "#ac91ff", "#c2aeff", "#120a26", "#3f6bff"),
        ("sakura", "Sakura", "#ff8cc6", "#ffa9d4", "#240a18", "#7a5cff"),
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

    /// <summary>The saved look, read before the engine has answered, so that the window does not open in another one first. It only
    /// looks at the two names; the engine reads and checks the settings.</summary>
    public static void ApplySaved()
    {
        System.Text.Json.Nodes.JsonObject? saved = null;
        try
        {
            using var f = new System.IO.FileStream(System.IO.Path.Combine(DataDir.Path, "settings.json"), System.IO.FileMode.Open, System.IO.FileAccess.Read,
                System.IO.FileShare.ReadWrite | System.IO.FileShare.Delete);
            if (f.Length < 1 << 20) saved = System.Text.Json.Nodes.JsonNode.Parse(f) as System.Text.Json.Nodes.JsonObject;
        }
        catch { }                                                                  // a new Ellis has none yet; a damaged one is the engine's to report
        try { Apply(saved); }
        catch { Apply(Usual); }
    }

    /// <summary>The look in these settings (a look or colour that this version does not know means the usual one).</summary>
    public static void Apply(System.Text.Json.Nodes.JsonObject? settings)
    {
        Apply(J.Str(settings, "ui_theme"), J.Str(settings, "ui_accent"));
        TextSize.Apply(J.Str(settings, "ui_size"));
    }

#if DEBUG
    public static bool? DarkForPictures;
    /// <summary>--snap-look glass-ocean: the pictures show this look, whatever the settings say (the Legacy ones stay Legacy).</summary>
    static readonly string[]? LookForPictures = Environment.GetCommandLineArgs().SkipWhile(x => x != "--snap-look").Skip(1).FirstOrDefault()?.Split('-');
#endif
    public static void Apply(string? t, string? accent = null)
    {
#if DEBUG
        if (LookForPictures is { Length: 2 } l && t != "legacy") (t, accent) = (l[0], l[1]);
#endif
        var v = t is "legacy" or "modern" ? t : Usual;
        var a = Accents.FirstOrDefault(x => x.key == accent);
        if (a.key == null) a = Accents[0];
#if DEBUG
        bool dark = DarkForPictures ?? WindowsDark();
#else
        bool dark = WindowsDark();
#endif
        var key = v + (v != "legacy" ? "-" + a.key : dark ? "-dark" : "");
        if (key == _appliedKey) return;
        _appliedKey = key;
        Current = v; Accent = a.key;
        var pal = new Dictionary<string, string>(v == "modern" ? Modern : v == "glass" ? Glass : dark ? LegacyDark : LegacyLight);
        if (v == "glass" || v == "modern" && a.key != Accents[0].key)
        {
            (pal["Rust"], pal["RustHover"], pal["OnRust"]) = (a.rust, a.hover, a.on);
            pal["Sel"] = v == "glass" ? "#2a" + a.rust[1..] : Mix(pal["Paper"], a.rust, 0.14);
            pal["SelLine"] = v == "glass" ? "#70" + a.rust[1..] : Mix(pal["Paper"], a.rust, 0.32);
        }
        foreach (var (k, same) in new[] { ("Float", "Raised"), ("Sheet", "Surface"), ("Bare", "Paper"), ("Caption", "Side"), ("Rim", "Line"), ("Face", "Raised"), ("Main", "Rust"), ("MainRim", "Rust"), ("Ground", "Paper") })
            pal.TryAdd(k, pal[same]);
        var res = Application.Current.Resources;
        foreach (var (k, hex) in pal)
        {
            var c = (Color)ColorConverter.ConvertFromString(hex);
            var b = new SolidColorBrush(c); b.Freeze();
            res[k] = b;
            res[k + "Color"] = c;
        }
        if (v == "glass")
        {
            // the light falls from the top left: a bright upper edge, and a face that is a little lighter above. The glass is smoked:
            // it calms the light behind it, so that text can be read on its brightest spot too (Readable in MoreWindow.cs)
            res["Ground"] = Light(a.rust, a.light);
            res["Surface"] = Fall("#80222731", "#8c14171d");
            res["Rim"] = Fall("#59ffffff", "#17ffffff", true);
            res["Face"] = Fall("#26ffffff", "#0fffffff");
            res["Main"] = Fall(Mix(a.rust, "#ffffff", 0.22), a.rust);
            res["MainRim"] = Fall(Mix(a.rust, "#ffffff", 0.65), a.rust);
        }
        foreach (var (k, usual, round) in new[] { ("RCard", 10, 18), ("RBtn", 6, 16), ("RNav", 7, 14), ("RField", 6, 11), ("RSheet", 12, 22) })
            res[k] = new CornerRadius(v == "glass" ? round : usual);
        // tints used for hovers and badges
        byte soft = (byte)(v == "glass" ? 0x1c : 0x22);
        Tint(res, "RustSoft", pal["Rust"], (byte)(v == "glass" ? 0x15 : soft));
        foreach (var k in new[] { "Critical", "High", "Medium", "Ok", "Info" }) Tint(res, k + "Soft", pal[k], soft);
        Changed?.Invoke();
    }
    static string _appliedKey = "";

    /// <summary>The first colour with that much of the second in it.</summary>
    static string Mix(string one, string two, double part)
    {
        Color a = (Color)ColorConverter.ConvertFromString(one), b = (Color)ColorConverter.ConvertFromString(two);
        byte M(byte x, byte y) => (byte)Math.Round(x + (y - x) * part);
        return $"#{M(a.R, b.R):x2}{M(a.G, b.G):x2}{M(a.B, b.B):x2}";
    }

    static Brush Fall(string above, string below, bool slanted = false)
    {
        var b = new LinearGradientBrush((Color)ColorConverter.ConvertFromString(above), (Color)ColorConverter.ConvertFromString(below), new Point(0, 0), new Point(slanted ? 0.6 : 0, 1));
        b.Freeze();
        return b;
    }

    /// <summary>The light behind the glass: nearly black, with a glow of the colour at the top left and of its companion at the lower
    /// right. A small picture that is stretched, drawn once: it costs nothing while the window is open. The fine grain keeps a dark
    /// slope from showing steps.</summary>
    static Brush Light(string one, string two)
    {
        const int w = 480, h = 300;
        Color a = (Color)ColorConverter.ConvertFromString(one), b = (Color)ColorConverter.ConvertFromString(two);
        var glows = new[] { (0.10, -0.05, 0.62, 0.26, a), (0.98, 0.95, 0.75, 0.28, b), (0.72, 0.02, 0.45, 0.12, b), (0.30, 1.10, 0.50, 0.12, a) };
        var px = new byte[w * h * 4];
        var grain = new Random(7);
        for (int y = 0, i = 0; y < h; y++)
            for (var x = 0; x < w; x++, i += 4)
            {
                double red = 13, green = 14, blue = 19;
                foreach (var (cx, cy, size, strength, c) in glows)
                {
                    double dx = (x / (double)w - cx) * 1.25, dy = y / (double)h - cy, d = Math.Sqrt(dx * dx + dy * dy) / size;
                    if (d >= 1) continue;
                    var k = strength * Math.Pow(1 - d * d, 2);
                    red += (c.R - red) * k; green += (c.G - green) * k; blue += (c.B - blue) * k;
                }
                var g = grain.NextDouble() - 0.5;
                (px[i], px[i + 1], px[i + 2], px[i + 3]) = ((byte)Math.Round(blue + g), (byte)Math.Round(green + g), (byte)Math.Round(red + g), 255);
            }
        var pic = System.Windows.Media.Imaging.BitmapSource.Create(w, h, 96, 96, PixelFormats.Bgr32, null, px, w * 4);
        pic.Freeze();
        var brush = new ImageBrush(pic) { Stretch = Stretch.Fill };
        brush.Freeze();
        return brush;
    }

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
            if (res["CaptionColor"] is not Color paper || res["InkColor"] is not Color ink || res["Line2Color"] is not Color line) return;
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
    public static void Reapply() { _appliedKey = ""; Apply(Current, Accent); }
}
