// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace Ellis.Core;

/// <summary>
/// The looks as brush resources: Terminal (a console: one width of letter, thin rules, amber, light or dark following Windows; the
/// default), Windows (flat, as Windows 11's own apps, light or dark following Windows), Glass (see-through cards over a soft light), Modern (dark, compact) and Legacy (the paper look, light or dark following Windows). All but
/// Legacy come in the colours of Accents. XAML uses {DynamicResource Ink} etc., so switching repaints everything.
/// What lies under what: Ground (windows and whole pages), Side and Paper (the menu and the page beside it) on it, Surface (cards) on
/// those and Raised on that. Edge is the rim of what can be pressed, Foot the lower edge of a field, Stroke the outline of a box to
/// tick. Float and Sheet are for what
/// covers other text (lists that drop down, notices, questions): never see-through. Bare is for what only needs a colour of its own
/// where the ground has none.
/// While one of Windows' contrast themes is on, every look gives way to its colours (see <see cref="Contrast"/>).
/// </summary>
public static class Theme
{
    /// <summary>The look of a new Ellis, and of settings that name none (protect.DEFAULTS says the same).</summary>
    public const string Usual = "terminal";
    /// <summary>Setup and the uninstaller: their windows have a fixed size, made for these letters, and nothing in them runs as a log does.</summary>
    public const string OfSetup = "windows";
    public static string Current { get; private set; } = "";
    public static string Accent { get; private set; } = "";
    public static bool IsModern => Current != "legacy";
    public static bool IsTerminal => Current == "terminal";
    public static event Action? Changed;

    // the colours of Windows 11's own controls (WinUI): grey grounds, white or slightly lighter cards, one colour
    static readonly Dictionary<string, string> WinLight = new()
    {
        ["Side"] = "#f3f3f3", ["Paper"] = "#f9f9f9", ["Surface"] = "#ffffff", ["Raised"] = "#0a000000", ["Raised2"] = "#10000000",
        ["Ink"] = "#1b1b1b", ["Ink2"] = "#5c5c5c", ["Ink3"] = "#696969",
        ["Line"] = "#e5e5e5", ["Line2"] = "#ebebeb", ["Line3"] = "#d0d0d0",
        ["Hover"] = "#0a000000", ["Sel"] = "#12000000", ["Backdrop"] = "#4d000000",
        ["Ok"] = "#0f7b0f", ["Critical"] = "#c42b1c", ["High"] = "#9f4a00", ["Medium"] = "#7a5d00", ["Low"] = "#0f7b0f", ["Info"] = "#5c5c5c",
        ["Logo"] = "#d9532c", ["Float"] = "#fbfbfb", ["Sheet"] = "#ffffff", ["Bare"] = "#00ffffff", ["Ground"] = "#f3f3f3", ["Caption"] = "#f3f3f3",
        ["Rim"] = "#e5e5e5", ["Page"] = "#f9f9f9", ["Face"] = "#fdfdfd", ["Edge"] = "#d4d4d4", ["Field"] = "#ffffff", ["Foot"] = "#868686", ["Stroke"] = "#868686",
    };
    static readonly Dictionary<string, string> WinDark = new()
    {
        ["Side"] = "#202020", ["Paper"] = "#272727", ["Surface"] = "#323232", ["Raised"] = "#0cffffff", ["Raised2"] = "#14ffffff",
        ["Ink"] = "#ffffff", ["Ink2"] = "#cfcfcf", ["Ink3"] = "#a8a8a8",
        ["Line"] = "#1d1d1d", ["Line2"] = "#3d3d3d", ["Line3"] = "#4a4a4a",
        ["Hover"] = "#0cffffff", ["Sel"] = "#16ffffff", ["Backdrop"] = "#80000000",
        ["Ok"] = "#6ccb5f", ["Critical"] = "#ff99a4", ["High"] = "#ffb066", ["Medium"] = "#f4cf5d", ["Low"] = "#6ccb5f", ["Info"] = "#c0c0c0",
        ["Logo"] = "#d9532c", ["Float"] = "#2c2c2c", ["Sheet"] = "#2b2b2b", ["Bare"] = "#00000000", ["Ground"] = "#202020", ["Caption"] = "#202020",
        ["Rim"] = "#1d1d1d", ["Page"] = "#272727", ["Face"] = "#3b3b3b", ["Edge"] = "#474747", ["Field"] = "#2d2d2d", ["Foot"] = "#9a9a9a", ["Stroke"] = "#9a9a9a",
    };
    // a console: everything on one ground, parted by thin rules. Amber is the colour it works in; green only means safe or on, red only
    // harmful or off
    static readonly Dictionary<string, string> TermDark = new()
    {
        ["Side"] = "#0b0a09", ["Paper"] = "#0b0a09", ["Surface"] = "#0b0a09", ["Raised"] = "#12ffe9c4", ["Raised2"] = "#20ffe9c4",
        ["Ink"] = "#f0eadd", ["Ink2"] = "#bdb4a4", ["Ink3"] = "#9a9181",
        ["Line"] = "#302b22", ["Line2"] = "#25211a", ["Line3"] = "#4f483a",
        ["Hover"] = "#12ffe9c4", ["Backdrop"] = "#b0000000",
        ["Ok"] = "#4fd67a", ["Critical"] = "#ff6f63", ["High"] = "#ff9a5f", ["Medium"] = "#f0d650", ["Low"] = "#4fd67a", ["Info"] = "#ada494",
        ["Logo"] = "#d9532c", ["Float"] = "#171511", ["Sheet"] = "#13110e", ["Bare"] = "#00000000", ["Ground"] = "#0b0a09", ["Caption"] = "#0b0a09",
        ["Rim"] = "#3a3429", ["Page"] = "#0b0a09", ["Face"] = "#16140f", ["Edge"] = "#5f5645", ["Field"] = "#100e0b", ["Foot"] = "#8f8470", ["Stroke"] = "#8f8470",
    };
    static readonly Dictionary<string, string> TermLight = new()
    {
        ["Side"] = "#f5f5f2", ["Paper"] = "#f5f5f2", ["Surface"] = "#f5f5f2", ["Raised"] = "#0c1c1a16", ["Raised2"] = "#161c1a16",
        ["Ink"] = "#1b1a17", ["Ink2"] = "#55524b", ["Ink3"] = "#67635a",
        ["Line"] = "#d3d1c9", ["Line2"] = "#dfddd6", ["Line3"] = "#b3afa4",
        ["Hover"] = "#0c1c1a16", ["Backdrop"] = "#59000000",
        ["Ok"] = "#17692b", ["Critical"] = "#b3241b", ["High"] = "#96390a", ["Medium"] = "#6b5300", ["Low"] = "#17692b", ["Info"] = "#55524b",
        ["Logo"] = "#d9532c", ["Float"] = "#fdfdfb", ["Sheet"] = "#fbfbf9", ["Bare"] = "#00ffffff", ["Ground"] = "#f5f5f2", ["Caption"] = "#f5f5f2",
        ["Rim"] = "#c4c1b7", ["Page"] = "#f5f5f2", ["Face"] = "#fcfcfa", ["Edge"] = "#98948a", ["Field"] = "#fdfdfb", ["Foot"] = "#7a766b", ["Stroke"] = "#7a766b",
    };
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

    /// <summary>The same colours for a light ground: dark enough for white text on them, and for links.</summary>
    static readonly Dictionary<string, (string rust, string hover)> OnLight = new()
    {
        ["ember"] = ("#b84600", "#a33e00"), ["ocean"] = ("#005fb8", "#0053a0"), ["violet"] = ("#6547bd", "#573ba8"), ["sakura"] = ("#ad2e68", "#97265a"),
    };

    /// <summary>Ellis's own colour on a console: the amber of the old screens.</summary>
    static readonly (string rust, string hover, string on) AmberDark = ("#ffb000", "#ffc848", "#1a1000"), AmberLight = ("#8a5000", "#734300", "#ffffff");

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
        Buddy.Look(J.Bool(settings, "ui_buddy"));
    }

    /// <summary>As if Windows were set so: for the pictures and the tests. Null: as it is set.</summary>
    public static bool? DarkForPictures;

    /// <summary>As if this contrast theme were on, for the tests: the colours of windows, text and links.</summary>
    public static string[]? ContrastForPictures;

    /// <summary>One of Windows' contrast themes is on: then its few colours are the only ones, whatever look was chosen. Who switches
    /// that on can't read others.</summary>
    public static bool Contrast { get; private set; }

    static string[]? ContrastColours()
    {
        if (ContrastForPictures != null) return ContrastForPictures;
        if (!SystemParameters.HighContrast) return null;
        static string Hex(Color c) => $"#{c.R:x2}{c.G:x2}{c.B:x2}";
        return new[] { Hex(SystemColors.WindowColor), Hex(SystemColors.WindowTextColor), Hex(SystemColors.HotTrackColor) };
    }

    /// <summary>Flat, every edge drawn in the colour of the text, and links and the main button in the colour of links. A risk has no
    /// colour of its own then: it is always named in words or by a sign too.</summary>
    static Dictionary<string, string> InContrast(string window, string text, string link)
    {
        var pal = new Dictionary<string, string>
        {
            ["Raised"] = "#14" + text[1..], ["Raised2"] = "#20" + text[1..], ["Hover"] = "#1c" + text[1..], ["Sel"] = "#30" + text[1..], ["SelLine"] = text,
            ["Rust"] = link, ["RustHover"] = text, ["OnRust"] = window, ["Danger"] = text, ["OnDanger"] = window, ["Backdrop"] = "#99000000", ["Logo"] = "#d9532c",
        };
        foreach (var k in new[] { "Side", "Paper", "Surface", "Float", "Sheet", "Bare", "Ground", "Caption", "Page", "Face", "Field" }) pal[k] = window;
        foreach (var k in new[] { "Ink", "Ink2", "Ink3", "Line", "Line2", "Line3", "Rim", "Edge", "Foot", "Stroke", "Ok", "Critical", "High", "Medium", "Low", "Info" }) pal[k] = text;
        return pal;
    }

#if DEBUG
    /// <summary>--snap-look glass-ocean: the pictures show this look, whatever the settings say (the Legacy ones stay Legacy).</summary>
    static readonly string[]? LookForPictures = Environment.GetCommandLineArgs().SkipWhile(x => x != "--snap-look").Skip(1).FirstOrDefault()?.Split('-');
    /// <summary>--snap-light and --snap-dark: as if Windows were set so.</summary>
    static readonly bool? LightOrDark = Environment.GetCommandLineArgs().Contains("--snap-dark") ? true : Environment.GetCommandLineArgs().Contains("--snap-light") ? false : null;
#endif
    public static void Apply(string? t, string? accent = null)
    {
#if DEBUG
        if (LookForPictures is { Length: 2 } l && t != "legacy") (t, accent) = (l[0], l[1]);
#endif
        var v = t is "windows" or "legacy" or "modern" or "glass" ? t : Usual;
        var a = Accents.FirstOrDefault(x => x.key == accent);
        if (a.key == null) a = Accents[0];
#if DEBUG
        bool dark = DarkForPictures ?? LightOrDark ?? WindowsDark();
#else
        bool dark = DarkForPictures ?? WindowsDark();
#endif
        var contrast = ContrastColours();
        bool term = v == "terminal", flat = v is "windows" or "terminal" || contrast != null, glass = v == "glass" && contrast == null;
        var key = v + (v != "legacy" ? "-" + a.key : "") + (dark && (flat || v == "legacy") ? "-dark" : "") + (contrast != null ? "-" + string.Join("", contrast) : "");
        if (key == _appliedKey) return;
        _appliedKey = key;
        Current = v; Accent = a.key; Contrast = contrast != null;
        var pal = contrast != null ? InContrast(contrast[0], contrast[1], contrast[2]) : new Dictionary<string, string>(term ? dark ? TermDark : TermLight : flat ? dark ? WinDark : WinLight : v == "modern" ? Modern : v == "glass" ? Glass : dark ? LegacyDark : LegacyLight);
        if (contrast != null) { }
        else if (flat)
        {
            (pal["Rust"], pal["RustHover"], pal["OnRust"]) = dark ? (a.rust, a.hover, a.on) : (OnLight[a.key].rust, OnLight[a.key].hover, "#ffffff");
            if (term && a.key == Accents[0].key) (pal["Rust"], pal["RustHover"], pal["OnRust"]) = dark ? AmberDark : AmberLight;
            if (term) pal["Sel"] = "#26" + pal["Rust"][1..];
            // (amber is too bright for words on a light ground, but not for a button with dark words on it)
            if (term && !dark && a.key == Accents[0].key) (pal["Main"], pal["MainRim"], pal["MainHover"], pal["OnMain"]) = ("#ffb000", "#946000", "#ffc848", "#1a1000");
            pal["SelLine"] = "#66" + pal["Rust"][1..];
        }
        else if (v == "glass" || v == "modern" && a.key != Accents[0].key)
        {
            (pal["Rust"], pal["RustHover"], pal["OnRust"]) = (a.rust, a.hover, a.on);
            pal["Sel"] = v == "glass" ? "#2a" + a.rust[1..] : Mix(pal["Paper"], a.rust, 0.14);
            pal["SelLine"] = v == "glass" ? "#70" + a.rust[1..] : Mix(pal["Paper"], a.rust, 0.32);
        }
        foreach (var (k, same) in new[] { ("Float", "Raised"), ("Sheet", "Surface"), ("Bare", "Paper"), ("Caption", "Side"), ("Rim", "Line"), ("Face", "Raised"), ("Main", "Rust"), ("MainRim", "Rust"), ("MainHover", "RustHover"), ("OnMain", "OnRust"), ("Ground", "Paper"), ("Page", "Bare"), ("Edge", "Rim"), ("Field", "Paper"), ("Foot", "Line3"), ("Stroke", "Ink3"), ("Head", term && contrast == null ? "Rust" : "Ink") })
            pal.TryAdd(k, pal[same]);
        pal.TryAdd("Danger", "#c42b1c"); pal.TryAdd("OnDanger", "#ffffff");       // (the same red in light and dark: in dark, Critical is a pale colour for text)
        var res = Application.Current.Resources;
        foreach (var (k, hex) in pal)
        {
            var c = (Color)ColorConverter.ConvertFromString(hex);
            var b = new SolidColorBrush(c); b.Freeze();
            res[k] = b;
            res[k + "Color"] = c;
        }
        if (glass)
        {
            // the light falls from the top left: a bright upper edge, and a face that is a little lighter above. The glass is smoked:
            // it calms the light behind it, so that text can be read on its brightest spot too (Readable in MoreWindow.cs)
            res["Ground"] = Light(a.rust, a.light);
            res["Surface"] = Fall("#80222731", "#8c14171d");
            res["Rim"] = res["Edge"] = Fall("#59ffffff", "#17ffffff", true);
            res["Face"] = Fall("#26ffffff", "#0fffffff");
            res["Main"] = Fall(Mix(a.rust, "#ffffff", 0.22), a.rust);
            res["MainRim"] = Fall(Mix(a.rust, "#ffffff", 0.65), a.rust);
        }
        // (Windows 11: 4 for what can be pressed and the cards of a page, 8 for what lies over the page)
        foreach (var (k, win, usual, round) in new[] { ("RCard", 4, 10, 18), ("RBtn", 4, 6, 16), ("RNav", 4, 7, 14), ("RField", 4, 6, 11), ("RSheet", 8, 12, 22) })
            res[k] = new CornerRadius(term ? 0 : flat ? win : glass ? round : usual);
        // the small ones are the same in every look but the console, which has none
        foreach (var (k, r) in new[] { ("RSmall", 4.0), ("RFocus", 6.0), ("RSwitch", 10.0), ("RKnob", 6.0), ("RBadge", 8.0), ("RThumb", 3.0), ("RTrack", 2.0), ("RLine", 1.5) })
            res[k] = new CornerRadius(term ? 0 : r);
        // a card is a box, and on a console a rule with what belongs to it below
        res["BCard"] = term ? new Thickness(0, 1, 0, 0) : new Thickness(1);
        // (every PC with Windows 11 has the first, one with Windows 10 at least the last)
        res["FText"] = term ? Console : Text;
        res["FDisplay"] = term ? Console : Display;
        res["SH1"] = term ? 24.0 : 28.0; res["LH1"] = term ? 32.0 : 36.0;
        res["SH2"] = term ? 18.0 : 20.0;
        res["SHint"] = term ? 13.0 : 12.0; res["LHint"] = term ? 20.0 : 18.0;      // (letters of one width are hard to read when they are small and close)
        // the page beside the menu: in the Windows look a sheet of its own, with a rounded corner under the title bar
        res["RPage"] = new CornerRadius(flat && !term ? 8 : 0, 0, 0, 0);
        res["BPage"] = flat && !term ? new Thickness(1, 1, 0, 0) : new Thickness(1, 0, 0, 0);
        // tints used for hovers and badges
        byte soft = (byte)(term ? 0x12 : flat ? 0x0d : glass ? 0x1c : 0x22);
        Tint(res, "RustSoft", pal["Rust"], (byte)(glass ? 0x15 : soft));
        foreach (var k in new[] { "Critical", "High", "Medium", "Ok", "Info" }) Tint(res, k + "Soft", pal[k], soft);
        Changed?.Invoke();
    }
    static string _appliedKey = "";
    static readonly FontFamily Console = new("Cascadia Mono, Cascadia Code, Consolas"), Text = new("Segoe UI Variable Text, Segoe UI"), Display = new("Segoe UI Variable Display, Segoe UI");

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
    /// otherwise left as it is. With a contrast theme the title bar is Windows' own. Call again when the theme changes.</summary>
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
            const int own = -1;                                                    // DWMWA_COLOR_DEFAULT
            int c = Contrast ? own : Ref(paper); DwmSetWindowAttribute(h, 35, ref c, sizeof(int));  // DWMWA_CAPTION_COLOR
            int t = Contrast ? own : Ref(ink); DwmSetWindowAttribute(h, 36, ref t, sizeof(int));    // DWMWA_TEXT_COLOR
            int b = Contrast ? own : Ref(line); DwmSetWindowAttribute(h, 34, ref b, sizeof(int));   // DWMWA_BORDER_COLOR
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

    /// <summary>Call when Windows switches light/dark (Terminal, Windows and Legacy follow it) or a contrast theme (all do).</summary>
    public static void Reapply() { _appliedKey = ""; Apply(Current, Accent); }
}
