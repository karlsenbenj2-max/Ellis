// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Riza Karlsen
// The window as people really use it: large text set in Windows, double clicks, a key held down, closing with changes that were not
// applied, going back, very long names, a screen that is gone, and names that are written to be misread. (tests/test_rough_use.py)
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Ellis.Core;
using Ellis.Engine;
using Ellis.Setup;
using Ellis.Views;
using static Program;

static partial class HandsWindow
{
    static JsonArray Called(string name) => (JsonArray)Wait(_engine.Call("test_calls", name))["args"];

    static void Rough()
    {
        _w.Content = new Grid();                              // (the real one lies in the test's own window)
        try { foreach (var part in new Action[] { LargeText, Presses, Unapplied, Returning, LongNames, Gone, Misread, DayAndNight, Extensions }) part(); }
        finally { _w.Content = null; }
    }

    static void LargeText()
    {
        var work = typeof(SystemParameters).GetField("_workArea", BindingFlags.NonPublic | BindingFlags.Static);
        _ = SystemParameters.WorkArea;
        var real = work.GetValue(null);
        try
        {
            work.SetValue(null, new Rect(0, 0, 1920, 1040));
            TextSize.OfWindows = () => 1.5; TextSize.Again();
            Check("larger text that is set in Windows counts in Ellis", TextSize.Factor == 1.5 && _w.MinWidth == 980 * 1.5, TextSize.Factor + ", at least " + _w.MinWidth);
            TextSize.Apply("xlarge");
            Check("... and is not made smaller by Ellis's own setting", TextSize.Factor == 1.5, TextSize.Factor);
            var setup = new SetupWindow(new Installer());
            Check("... and in Setup", setup.Width == 800 * 1.5 && ((FrameworkElement)setup.Content).LayoutTransform.Value.M11 == 1.5, setup.Width);
            setup.Close();
            TextSize.OfWindows = () => 1.1; TextSize.Again();
            Check("... the larger of the two counts", TextSize.Factor == 1.3, TextSize.Factor);
            TextSize.OfWindows = () => 2.25; TextSize.Again();
            Check("... as far as a page still fits on the screen", TextSize.Factor > 1.8 && 560 * TextSize.Factor <= 1040, TextSize.Factor);
        }
        finally { work.SetValue(null, real); TextSize.OfWindows = () => 1; TextSize.Apply("normal"); }
    }

    static bool Down(UIElement on, int at)
    {
        var e = new MouseButtonEventArgs(Mouse.PrimaryDevice, at, MouseButton.Left) { RoutedEvent = UIElement.PreviewMouseLeftButtonDownEvent };
        on.RaiseEvent(e);
        return !e.Handled;
    }

    static bool Key_(UIElement on, Key k, bool held)
    {
        var e = new KeyEventArgs(Keyboard.PrimaryDevice, _src, Environment.TickCount, k) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
        if (held) typeof(KeyEventArgs).GetMethod("SetRepeat", Any).Invoke(e, new object[] { true });
        on.RaiseEvent(e);
        return !e.Handled;
    }

    static void Presses()
    {
        OneClick.Watch();
        Button a = Ui.Btn("One", () => { }), b = Ui.Btn("Other", () => { }), twice = OneClick.Twice(Ui.Btn("Twice", () => { }));
        int t = Environment.TickCount + 100000;
        Check("the first click counts", Down(a, t));
        Check("the second of a double click does not, on the same button", !Down(a, t + 120));
        Check("... nor on what has come under the mouse", !Down(b, t + 200));
        Check("... a click after a moment does", Down(b, t + 500));
        Check("... and where a double click is asked for", Down(twice, t + 600));
        Check("Enter counts once, however long it is held", Key_(a, Key.Enter, false) && !Key_(a, Key.Enter, true) && !Key_(a, Key.Space, true));
        Check("... other keys may be held", Key_(a, Key.Tab, true));

        int ran = 0; var hold = new TaskCompletionSource();
        async Task Work() { ran++; await hold.Task; }
        _ = OneClick.Alone("x", Work); _ = OneClick.Alone("x", Work);
        Check("the same thing does not run twice at once", ran == 1, ran);
        hold.SetResult(); Pump(50);
        _ = OneClick.Alone("x", Work);
        Check("... and again afterwards", ran == 2, ran);

        var act = Method(View("blocked"), "Act");
        int before = Called("gate_end").Count;
        for (int i = 0; i < 3; i++) act.Invoke(View("blocked"), new object[] { "gate_end", JsonValue.Create(7), "done", null });
        Pump(300);
        Check("Block pressed three times asks the engine once", Called("gate_end").Count == before + 1, Called("gate_end").Count - before);
    }

    static void Unapplied()
    {
        var ask = Ellis.MainWindow.AskToLeave;
        var leave = Method(_w, "LeaveChanges");
        bool Leave() => (bool)leave.Invoke(_w, null);
        var asked = new List<string>(); bool answer = false;
        Ellis.MainWindow.AskToLeave = (title, text) => { asked.Add(title + " | " + text); return answer; };
        try
        {
            Check("closing asks nothing when nothing waits", Leave() && asked.Count == 0);
            _w.Go("overview");
            Pending.Stage("ui_size", "large"); Pending.Stage("quiet", true);
            Check("closing with changes that are not applied asks first", !Leave() && asked.Count == 1 && asked[0].StartsWith("2 changes are not applied yet"), string.Join(" / ", asked));
            Check("... and No goes back to them, all still there", S.View == "settings" && Pending.Items.Count == 2, S.View + " " + Pending.Items.Count);
            _w.GetType().GetMethods(Any).First(m => m.Name == "OnClosing" && m.GetParameters().Length == 2).Invoke(_w, new object[] { null, new System.ComponentModel.CancelEventArgs() }); Pump(100);
            Check("... also from the window's own X", asked.Count == 2 && !(bool)Field(_w, "_quitting"), asked.Count);
            int downloads = Called("update_install").Count;
            S.State["update"] = JsonNode.Parse("""{"info":{"newer":true,"latest":"9.9.9"}}""");
            Method(View("settings"), "UpdateInstall").Invoke(View("settings"), null); Pump(100);
            Check("an update does not close Ellis over them", Called("update_install").Count == downloads && Pending.Items.Count == 2);
            S.State.Remove("update");
            answer = true;
            Check("... Yes lets them go", Leave() && Pending.Items.Count == 0 && TextSize.Factor == 1, Pending.Items.Count);
        }
        finally { Ellis.MainWindow.AskToLeave = ask; Pending.Discard(); }
    }

    static void Returning()
    {
        _w.Go("other"); Pump(100);
        var link = (TextBox)Field(View("other"), "_linkIn");
        link.Text = "https://example.com/a";
        _w.Go("quarantine"); Pump(150);
        var grid = Under(View("quarantine")).OfType<DataGrid>().First(g => g.IsVisible);
        grid.SelectedIndex = 3; var chosen = grid.SelectedItem;
        _w.Go("harden"); Pump(200);
        var tick = ((Dictionary<string, CheckBox>)Field(View("harden"), "_boxes")).Values.First();
        bool was = tick.IsChecked == true; tick.IsChecked = !was;
        foreach (var (wide, high) in new[] { (581.0, 964.0), (1900.0, 900.0), (964.0, 581.0) }) { Size(wide, high); Pump(60); }
        _w.Go("overview"); Pump(50);
        _w.Go("quarantine"); Pump(150);
        string Id(object row) => J.Str(row as JsonObject ?? row?.GetType().GetProperties(Any).Select(p => p.GetIndexParameters().Length == 0 ? p.GetValue(row) : null).OfType<JsonObject>().FirstOrDefault()
            ?? row?.GetType().GetFields(Any).Select(f => f.GetValue(row)).OfType<JsonObject>().FirstOrDefault(), "id");
        Check("a page remembers what was chosen on it", grid.SelectedIndex == 3 && Id(chosen) != "" && Id(grid.SelectedItem) == Id(chosen), grid.SelectedIndex + " " + Id(grid.SelectedItem) + " " + Id(chosen));
        _w.Go("harden"); Pump(200);
        Check("... and ticked", ((Dictionary<string, CheckBox>)Field(View("harden"), "_boxes")).Values.First().IsChecked == !was);
        _w.Go("other"); Pump(100);
        Check("... and typed, also when the window was turned on its side", link.Text == "https://example.com/a", link.Text);
        link.Text = "";

        var first = new WelcomeView(() => { });
        _w.ShowOverlay(first); Pump(200);
        var go = Method(first, "Go");
        var tz = (CheckBox)Field(first, "_trip"); bool had = tz.IsChecked == true; tz.IsChecked = !had;
        var keyed = (PasswordBox)Field(Field(first, "_mb"), "Pw"); keyed.Password = "test-only";
        int pages = SetupPages(first);
        for (int i = 1; i <= pages; i++) { go.Invoke(first, new object[] { i }); Pump(30); }
        for (int i = pages; i >= 1; i--) { go.Invoke(first, new object[] { i }); Pump(30); }
        Check("Back in the first-run pages keeps the ticks and what was typed", tz.IsChecked == !had && keyed.Password == "test-only");
        _w.HideOverlay(); Pump(50);

        var setup = new SetupWindow(new Installer());
        var show = setup.GetType().GetMethods(Any).First(m => m.Name == "Show" && m.GetParameters().Length == 1);
        var back = Method(setup, "OnBack");
        var dir = (TextBox)Field(setup, "_dir");
        var launch = (CheckBox)Field(setup, "_oLaunch"); launch.IsChecked = false;
        show.Invoke(setup, new object[] { "location" }); dir.Text = @"C:\Users\Public\Ellis test";
        show.Invoke(setup, new object[] { "options" }); Pump(50);
        back.Invoke(setup, null); Pump(50);
        Check("Back in Setup keeps the folder and the ticks", (string)Field(setup, "_page") == "location" && dir.Text == @"C:\Users\Public\Ellis test" && launch.IsChecked == false, dir.Text);
        setup.Close();
    }

    /// <summary>The extensions that are installed (Tools): what is malware says so first, and a list that was not read yet says that.</summary>
    static void Extensions()
    {
        string Item(string name, string level, bool read, string why) => $$"""{"name":"{{name}}","level":"{{level}}","points":0,"browsers":["Chrome","Edge"],"read":{{(read ? "true" : "false")}},"says":"Said about it.","why":[{{why}}],"may":["read every page"]}""";
        Answer("my_extensions", """{"ok":true,"later":true,"items":[]}""");
        var tools = new ToolsView(); var on = new UserControl { Content = tools };
        _w.ShowOverlay(on); tools.Shown(); Pump(300);
        var list = (StackPanel)Field(tools, "_extList"); var go = (Button)Field(tools, "_extBtn");
        string Read() { _shell.UpdateLayout(); return string.Join(" | ", Under(list).OfType<TextBlock>().Select(t => t.Text)); }
        Check("the first time, extensions are read only when asked", Read() == "Not checked yet." && (string)go.Content == "Check extensions", Read());
        Answer("my_extensions", $$"""{"ok":true,"later":false,"items":[{{Item("Bad", "critical", true, "\"listed\"")}},{{Item("Odd", "medium", true, "")}},{{Item("Fine", "low", true, "")}},{{Item("Late", "low", false, "")}}]}""");
        go.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); Pump(300);
        var text = Read();
        Check("... then each says what it is", new[] { "Malware", "Said about it. Why: listed.", "In Chrome and Edge.", "It may read every page.", "OK", "Not read", "did not get to read" }.All(text.Contains)
            && text.IndexOf("Bad", StringComparison.Ordinal) < text.IndexOf("Fine", StringComparison.Ordinal), text);
        Answer("my_extensions", """{"ok":false,"error":"odd"}"""); _ = (Task)typeof(ToolsView).GetMethod("LoadExtensions", Any).Invoke(tools, new object[] { false }); Pump(300);
        Check("... and that it could not be done", Read().Contains("Could not check: odd"), Read());
        _w.HideOverlay(); Pump(50);
    }

    static void LongNames()
    {
        var name = new string('W', 120) + LongFile + new string('m', 100);
        var line = Ui.T(name, "Body", wrap: false);
        var holder = new Border { Width = 200, Child = line };
        var page = new UserControl { Content = holder };
        _w.ShowOverlay(page); Pump(200);
        void Over(UIElement e) => e.RaiseEvent(new MouseEventArgs(Mouse.PrimaryDevice, Environment.TickCount) { RoutedEvent = Mouse.MouseEnterEvent });
        Over(line);
        Check("a name that is cut off shows all of it under the mouse", line.ToolTip is ToolTip { Content: string s } && s == name, line.ToolTip);
        line.Text = "short"; _shell.UpdateLayout(); Over(line);
        Check("... and one that fits shows nothing", line.ToolTip == null, line.ToolTip);
        line.ToolTip = "its own"; line.Text = name; _shell.UpdateLayout(); Over(line);
        Check("... and a tooltip of its own stays", line.ToolTip as string == "its own");
        _w.HideOverlay();
        var item = new JsonObject { ["name"] = name, ["level"] = "high" };
        var sheet = new SheetWindow("Quarantine " + name + "?", new object[] { "The file is moved.", Ui.NameList(new[] { (name, (string)"high", (string)null) }) }, "Quarantine", false, false);
        var inside = (FrameworkElement)sheet.Content; sheet.Content = null; inside.Width = 480;
        var on = new UserControl { Content = inside };
        _w.ShowOverlay(on); Pump(200); _shell.UpdateLayout();
        var bad = Cut(on);
        Check("a question about a file with a very long name has room for it and its buttons", bad.Count == 0 && Under(on).OfType<Button>().Count(b => b.IsVisible) == 2, Few(bad));
        _w.HideOverlay(); Pump(50);
    }

    static void Gone()
    {
        Check("a window on the screen can be reached", Ellis.MainWindow.CanBeReached(100, 100, 1000));
        Check("... one whose screen is gone cannot", !Ellis.MainWindow.CanBeReached(-31000, 100, -30000) && !Ellis.MainWindow.CanBeReached(100, 30000, 1000));
        Check("... nor one that only looks in at the edge", !Ellis.MainWindow.CanBeReached(-990, 100, 10) || SystemParameters.VirtualScreenLeft < 0);

        // an upright screen of 1080 beside the main one: the window used to hang over both of its edges, with the button to close it
        var upright = (2560, -441, 1080, 1872);
        var put = Ellis.MainWindow.Inside((2387, 35, 1426, 913), upright);
        Check("a window too wide for its screen is made to fit", put == (2580, 35, 1040, 913), put);
        Check("... one that only hangs over is moved", Ellis.MainWindow.Inside((3000, 1200, 1000, 800), upright) == (2640, 631, 1000, 800));
        Check("... one that fits stays", Ellis.MainWindow.Inside((2600, 0, 1000, 800), upright) == (2600, 0, 1000, 800));
        // a real window, never shown, pushed over the edge of the main screen
        var w = new Ellis.MainWindow(true);
        var h = new System.Windows.Interop.WindowInteropHelper(w).EnsureHandle();
        Push(h, IntPtr.Zero, 300, 0, (int)SystemParameters.PrimaryScreenWidth, 700, 0x14);
        typeof(Ellis.MainWindow).GetMethod("FitScreen", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(w, null);
        var spot = new int[4]; Where(h, spot);
        double scale = VisualTreeHelper.GetDpi(w).DpiScaleX;
        Check("... and a real window does so", spot[0] >= 0 && spot[2] <= SystemParameters.WorkArea.Right * scale + 1 && spot[2] - spot[0] > 400, string.Join(",", spot));
    }
    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "SetWindowPos")] static extern bool Push(IntPtr h, IntPtr after, int x, int y, int wide, int high, uint flags);
    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "GetWindowRect")] static extern bool Where(IntPtr h, [System.Runtime.InteropServices.Out] int[] r);

    static void Misread()
    {
        char turn = (char)0x202E;
        string real = "invoice" + turn + "fdp.exe", shown = "invoice[U+202E]fdp.exe";
        Wait(_engine.Call("test_answer", "probe_names", new JsonObject { ["path"] = @"C:\x\" + real, ["list"] = new JsonArray(real, "plain.txt") }));
        var r = Wait(_engine.Call("probe_names"));
        Check("a name that is written to be misread is shown as it is", J.Str(r, "path") == @"C:\x\" + shown && (string)r["list"][0] == shown && (string)r["list"][1] == "plain.txt", r);
        Wait(_engine.Call("probe_back", J.Str(r, "path"), new JsonArray(shown)));
        var args = (JsonArray)((JsonArray)JsonNode.Parse(Called("probe_back").ToJsonString()))[0];
        Check("... and the engine still gets the real one", Marks.Shown((string)args[0]) == @"C:\x\" + shown && RawHadTurn(), args);
        // (the answer above came back through the same door, so the engine is asked whether it saw the character itself)
        bool RawHadTurn() => J.Bool(Wait(_engine.Call("test_raw", "probe_back", "\\u202e")), "has");
        string hebrew = "\u05D7\u05E9\u05D1\u05D5\u05DF.pdf", markup = "<b>a</b> & \"{Binding X}\".exe";
        Check("names in other languages and with signs in them stay as they are", Marks.Shown(hebrew) == hebrew && Marks.Shown(markup) == markup && Ui.T(markup).Text == markup);
    }

    /// <summary>After a change between light and dark every text on every page can still be read.</summary>
    static void DayAndNight()
    {
        static double Lum(Color c) { double F(byte v) { double x = v / 255.0; return x <= 0.03928 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4); } return 0.2126 * F(c.R) + 0.7152 * F(c.G) + 0.0722 * F(c.B); }
        static Color Over(Color top, Color below) { double a = top.A / 255.0; byte M(byte x, byte y) => (byte)(x * a + y * (1 - a)); return Color.FromRgb(M(top.R, below.R), M(top.G, below.G), M(top.B, below.B)); }
        // (a control's own Background is only a wish: what is drawn are the borders and panels inside it)
        static Brush Ground(DependencyObject d) => d switch { Border b => b.Background, Panel p => p.Background, System.Windows.Shapes.Ellipse e => e.Fill, _ => null };
        // what lies below a text, the nearest first: whatever it is in, and the borders that lie beside it and as wide (a main button's colour)
        static IEnumerable<DependencyObject> Below(DependencyObject d)
        {
            for (var p = VisualTreeHelper.GetParent(d); p != null; d = p, p = VisualTreeHelper.GetParent(p))
            {
                bool mine = false;
                for (int i = VisualTreeHelper.GetChildrenCount(p) - 1; i >= 0; i--)
                {
                    var c = VisualTreeHelper.GetChild(p, i);
                    if (c == d) mine = true;
                    else if (mine && c is FrameworkElement { IsVisible: true, Opacity: > 0.9 } b and (Border or System.Windows.Shapes.Ellipse) && d is FrameworkElement f && b.ActualWidth >= f.ActualWidth && b.ActualHeight >= f.ActualHeight) yield return b;
                }
                yield return p;
            }
        }
        static Color? Behind(DependencyObject d)
        {
            var thin = new List<Color>();
            foreach (var p in Below(d))
            {
                var g = Ground(p);
                if (g == null) continue;
                if (g is not SolidColorBrush s) return null;                 // a picture or a gradient: not for a simple sum
                if (s.Color.A == 0 || s.Opacity == 0) continue;
                if (s.Color.A < 255 || s.Opacity < 1) { thin.Add(Color.FromArgb((byte)(s.Color.A * s.Opacity), s.Color.R, s.Color.G, s.Color.B)); continue; }
                var c = s.Color;
                for (int i = thin.Count - 1; i >= 0; i--) c = Over(thin[i], c);
                return c;
            }
            return null;
        }
        void Look(string key) { ((JsonObject)S.State["settings"])["ui_theme"] = key; Wait(_engine.Call("test_answer", "get_state", S.State.DeepClone())); }
        try
        {
            Look("windows"); Theme.DarkForPictures = false; Theme.Apply("windows"); Pump(50);
            foreach (var night in new[] { true, false })
            {
                Theme.DarkForPictures = night; Theme.Reapply();
                // WPF tells its windows that the colours have changed, but not the test's own: that hears it when its content is put in anew
                var all = _shell.Child; _shell.Child = null; _shell.Child = all; Size(964, 581); Pump(100);
                Check("the page is " + (night ? "dark" : "light"), Application.Current.TryFindResource("Page") is SolidColorBrush pg && Lum(pg.Color) < 0.2 == night);
                int n = 0;
                foreach (var k in Pages())
                {
                    Pump(120); _shell.UpdateLayout();
                    var bad = new List<string>();
                    foreach (var t in Under(_shell).OfType<TextBlock>().Where(t => t.IsVisible && t.Text.Trim() != "" && t.Opacity > 0.9))
                    {
                        if (t.Foreground is not SolidColorBrush f || Behind(t) is not { } g) continue;
                        if (Under_(t).Any(x => x is UIElement u && (!u.IsEnabled || u.Opacity < 0.9))) continue;
                        n++;
                        double x = Lum(Over(f.Color, g)), y = Lum(g), ratio = (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
                        if (ratio < 3) bad.Add(Short(t.Text) + " " + ratio.ToString("0.0") + " " + f.Color + " on " + g);
                    }
                    Check("all text can be read after the change to " + (night ? "dark: " : "light: ") + k, bad.Count == 0, bad.Count + ": " + string.Join(" | ", bad.Take(4)));
                }
                Check("... and there was some", n > 200, n);
            }
        }
        finally { Look("modern"); Theme.DarkForPictures = null; Theme.Apply("modern"); Pump(50); }
        static IEnumerable<DependencyObject> Under_(DependencyObject d) { for (; d != null; d = VisualTreeHelper.GetParent(d)) yield return d; }
    }
}
