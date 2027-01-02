// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
// More tests of the native window, run in a process of their own by tests/test_deep_native_window_more.py:
//   dotnet UnitTests.dll <python.exe> <more_engine.py> <scratch folder> more
// No window is shown and no Ellis engine runs (more_engine.py answers in its place).
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using Ellis.Core;
using Ellis.Engine;
using Ellis.Views;
using static Program;

static class MoreWindow
{
    static Store S => Store.I;
    static EngineClient _engine;
    static readonly List<(string level, string text)> Notices = new();

    static T Wait<T>(Task<T> t)
    {
        for (int i = 0; i < 100 && !t.IsCompleted; i++) Pump(20);
        return t.IsCompleted ? t.Result : default;
    }
    static void Answer(string name, string json) => Wait(_engine.Call("test_answer", name, JsonNode.Parse(json)));
    static int Calls(string name) => (int)J.Long(Wait(_engine.Call("test_calls", name)), "n", -1);
    static MethodInfo Method(object o, string name) => o.GetType().GetMethod(name, Any);
    static void SetField(object o, string name, object v) => o.GetType().GetField(name, Any).SetValue(o, v);

    static string PeerName(UIElement e) => UIElementAutomationPeer.CreatePeerForElement(e)?.GetName() ?? "";
    static string PeerHelp(UIElement e) => UIElementAutomationPeer.CreatePeerForElement(e)?.GetHelpText() ?? "";

    public static void Run(Application app, EngineClient client)
    {
        _engine = client;
        S.NoticeRaised += (l, t, _) => Notices.Add((l, t));
        Numbers();
        SmallScreen();

        var w = new Ellis.MainWindow(true);
        w.Boot();
        Pump(800);
        object View(string k) => Method(w, "ViewFor").Invoke(w, new object[] { k });
        Quarantine();
        SettingsPage(w, (SettingsView)View("settings"));
        Look();
        Tray(w);
        Unseen(w, (RealtimeView)View("realtime"));
        Names((ScanView)View("scan"), (RealtimeView)View("realtime"));
        Skip();
        ShortSetup();
        MainButton((OverviewView)View("overview"));
        WhatToDo((ScanView)View("scan"), (CheckView)View("check"));
        Score((OverviewView)View("overview"), (CheckView)View("check"));
        Shield(w, (OverviewView)View("overview"));
        Trouble(w, (OverviewView)View("overview"));
        Follows(w);
        Still((OverviewView)View("overview"));
        ManyEvents((RealtimeView)View("realtime"));
        Size(w);
        Finder(w, (SettingsView)View("settings"));
        Simple(w, (ScanView)View("scan"), (SettingsView)View("settings"), (RealtimeView)View("realtime"));
        EverythingHasAName(w, k => (FrameworkElement)View(k));
        Clock();
        Crash((ScanView)View("scan"));
        SessionEnd(app);
    }

    /// <summary>A number the window put into its own state is an int, not the long that parsed JSON has.</summary>
    static void Numbers()
    {
        var o = new JsonObject { ["n"] = 3, ["zero"] = 0, ["critical"] = 2 };
        Check("a count made in the window reads as itself", J.Long(o, "n") == 3, J.Long(o, "n"));
        Check("... also as yes or no", J.Bool(o, "n") && !J.Bool(o, "zero", true));
        Check("... and is listed", string.Join(",", Fmt.CountLine(o)) == "2 critical", string.Join(",", Fmt.CountLine(o)));
        var p = Obj("""{"n":3,"d":2.0,"s":"4"}""");
        Check("the engine's numbers read as before", J.Long(p, "n") == 3 && J.Long(p, "d") == 2 && J.Long(p, "s") == 4);
    }

    /// <summary>1920x1080 at 200% leaves 960x492 units: the window has to fit there, or its title bar is off the screen.</summary>
    static void SmallScreen()
    {
        var work = typeof(SystemParameters).GetField("_workArea", BindingFlags.NonPublic | BindingFlags.Static);
        var real = SystemParameters.WorkArea;
        if (work == null) { Check("the work area can be set for the test", false); return; }
        try
        {
            foreach (var (name, wide, high) in new[] { ("200%", 960.0, 492.0), ("175%", 1097.0, 569.0), ("a normal screen", 1920.0, 1040.0) })
            {
                work.SetValue(null, new Rect(0, 0, wide, high));
                var w = new Ellis.MainWindow(true);
                Check("the window fits on the screen at " + name, w.Height <= high && w.Width <= wide && w.MinHeight <= high && w.MinWidth <= wide,
                    w.Width + "x" + w.Height + " min " + w.MinWidth + "x" + w.MinHeight);
                if (high > 1000) Check("... and keeps its usual size there", w.Width == 1440 && w.Height == 920 && w.MinWidth == 980 && w.MinHeight == 620, w.Width + "x" + w.Height);
            }
            // the buttons of the first pages must still be inside the smallest window (the page above them scrolls)
            foreach (var page in new FrameworkElement[] { new AgreeView(() => { }), new WelcomeView(() => { }) })
            {
                page.Measure(new Size(940, 440));
                page.Arrange(new Rect(0, 0, 940, 440));
                var next = (Button)(page is AgreeView ? Field(page, "_yes") : Field(page, "_next"));
                var at = next.TranslatePoint(new Point(next.ActualWidth, next.ActualHeight), page);
                Check(page.GetType().Name + "'s button is on the small screen", next.ActualHeight > 0 && at.Y <= 440 && at.X <= 940, at);
            }
        }
        finally { work.SetValue(null, real); }
    }

    static void Quarantine()
    {
        Answer("quarantine_list", """[{"id":"a","name":"x.exe","level":"high"},{"id":"b","name":"y.exe","level":"low"}]""");
        _ = S.RefreshQuarantine();
        Pump(300);
        Check("the quarantine count follows the list", J.Long(S.State, "quarantine_count") == 2, J.Long(S.State, "quarantine_count"));
    }

    /// <summary>Settings asked Gatekeeper for its state each time it was drawn, and the answer had it drawn again: for
    /// ever, and the "Remove" buttons were replaced between a press and its release.</summary>
    static void SettingsPage(Ellis.MainWindow w, SettingsView v)
    {
        w.Go("settings");
        S.Mark("settings");
        Pump(500);
        int gate = Calls("gate_status"), rewind = Calls("rewind_status");
        var row = ((Panel)Field(v, "_allowList")).Children[0];
        Pump(1500);
        int g2 = Calls("gate_status") - gate, r2 = Calls("rewind_status") - rewind;
        Check("the open Settings page does not keep asking", g2 <= 2 && r2 <= 2, g2 + " and " + r2 + " calls in 1.5 s");
        // (the state is read again once, 5 s after the start, so the rows may be replaced once)
        if (!ReferenceEquals(row, ((Panel)Field(v, "_allowList")).Children[0])) { row = ((Panel)Field(v, "_allowList")).Children[0]; Pump(700); }
        Check("... and its buttons stay in place", ReferenceEquals(row, ((Panel)Field(v, "_allowList")).Children[0]));
        Check("the Gatekeeper line is drawn", Text(v, "_gateState").StartsWith("On:"), Text(v, "_gateState"));

        Answer("gate_status", """{"ok":true,"mode":"block","realtime_on":true,"programs_watch":true,"held":[{"pid":1}],"locked":[],"allowed":[]}""");
        S.HandleEvent(Obj("""{"type":"gate"}"""));
        Pump(300);
        Check("the line follows Gatekeeper's events", Text(v, "_gateState").Contains("One program is paused"), Text(v, "_gateState"));
        Answer("gate_status", """{"ok":true,"mode":"off","realtime_on":true,"programs_watch":true,"held":[],"locked":[],"allowed":[]}""");
        S.Mark("settings");
        Pump(300);
        Check("... and what was saved", Text(v, "_gateState") == "Off.", Text(v, "_gateState"));
    }

    static void Look()
    {
        Pending.Stage("ui_theme", "legacy");
        Check("a chosen look shows at once", Theme.Current == "legacy", Theme.Current);
        Wait(S.RefreshState());
        Check("it stays while it waits to be applied", Theme.Current == "legacy", Theme.Current);
        Pending.Discard();
        Check("discarding it brings the saved one back", Theme.Current == "modern", Theme.Current);
        Wait(S.RefreshState());
        Check("... which stays too", Theme.Current == "modern", Theme.Current);
        Pending.Stage("ui_accent", "ocean");
        Pending.Stage("ui_theme", "glass");
        Wait(S.RefreshState());
        Check("a look and its colour go together", Theme.Current == "glass" && Theme.Accent == "ocean", Theme.Current + " " + Theme.Accent);
        Check("... and are named in the question", string.Join("; ", Pending.Items.Select(x => string.Join(" ", Pending.Describe(x.Key, x.Value)))) is var said
            && Pending.Describe("ui_theme", "terminal").what.Contains("Terminal") && Pending.Describe("ui_theme", "windows").what.Contains("Windows") && said.Contains("appearance to Glass") && said.Contains("colour to Ocean"), said);
        // Windows shuts down while they wait for Apply: not applied, no question, and the next start says so, once
        var told = new List<string>();
        void Hear(string level, string text, bool stays) { if (stays) told.Add(text); }
        S.NoticeRaised += Hear;
        Ellis.MainWindow.NoteUnapplied();
        Ellis.MainWindow.TellUnapplied(); Ellis.MainWindow.TellUnapplied();
        Check("changes lost in a shutdown are said at the next start, once", told.Count == 1 && told[0].Contains("not saved"), told.Count);
        Pending.Discard();
        Ellis.MainWindow.NoteUnapplied(); Ellis.MainWindow.TellUnapplied();
        Check("... and nothing is said when none waited", told.Count == 1, told.Count);
        S.NoticeRaised -= Hear;
        Check("... and go back together", Theme.Current == "modern" && Theme.Accent == "ember", Theme.Current + " " + Theme.Accent);
        Theme.Apply("neon", "beige");
        Check("a look from another version is the usual one here", Theme.Current == Theme.Usual && Theme.Accent == "ember", Theme.Current + " " + Theme.Accent);
        // the window opens in the saved look, before the engine has said a word
        var file = System.IO.Path.Combine(DataDir.Path, "settings.json");
        bool own = System.IO.File.Exists(file);
        foreach (var (text, look, colour) in new[] { ("""{"ui_theme":"modern","ui_accent":"sakura"}""", "modern", "sakura"), ("""{"ui_theme":"modern"}""", "modern", "ember"),
            ("""{"ui_theme":7,"ui_accent":[]}""", Theme.Usual, "ember"), ("not settings", Theme.Usual, "ember"), ("", Theme.Usual, "ember") })
        {
            if (own) break;                                                        // (never over a file that somebody else made)
            if (text == "") System.IO.File.Delete(file); else System.IO.File.WriteAllText(file, text);
            Theme.ApplySaved();
            Check("the window opens in the saved look: " + (text == "" ? "no file" : text), Theme.Current == look && Theme.Accent == colour, Theme.Current + " " + Theme.Accent);
        }
        Check("... tried with a file of its own", !own);
        Readable();
        Theme.Apply("modern");
    }

    /// <summary>Every text colour on the lightest thing it can lie on: at least 4.5 to 1 (WCAG AA), in each look and colour.</summary>
    static void Readable()
    {
        static double Lum(Color c)
        {
            static double L(byte b) { var v = b / 255.0; return v <= 0.04045 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4); }
            return 0.2126 * L(c.R) + 0.7152 * L(c.G) + 0.0722 * L(c.B);
        }
        static double Ratio(Color a, Color b) { double x = Lum(a), y = Lum(b); return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05); }
        static Color Over(Color low, Color top)
        {
            byte M(byte l, byte t) => (byte)Math.Round(l + (t - l) * (top.A / 255.0));
            return Color.FromRgb(M(low.R, top.R), M(low.G, top.G), M(low.B, top.B));
        }
        // the lightest this brush can look on that colour (or the darkest)
        static Color On(Color low, string key, bool darkest = false)
        {
            var all = new List<Color>();
            switch (Theme.Brush(key))
            {
                case SolidColorBrush s: all.Add(s.Color); break;
                case GradientBrush g: all.AddRange(g.GradientStops.Select(x => x.Color)); break;
                case ImageBrush { ImageSource: System.Windows.Media.Imaging.BitmapSource p }:
                    var px = new byte[p.PixelWidth * p.PixelHeight * 4];
                    p.CopyPixels(px, p.PixelWidth * 4, 0);
                    for (int i = 0; i < px.Length; i += 4) all.Add(Color.FromRgb(px[i + 2], px[i + 1], px[i]));
                    break;
            }
            var by = all.Select(c => Over(low, c)).OrderBy(Lum).ToList();
            return darkest ? by[0] : by[^1];
        }
        var night = typeof(Theme).GetField("DarkForPictures", Any);
        Check("the Windows look can be tried in light and in dark", night != null);
        foreach (var look in new[] { "terminal light", "terminal dark", "windows light", "windows dark", "modern", "glass" })
            foreach (var a in Theme.Accents)
            {
                night?.SetValue(null, look.EndsWith("dark"));
                Theme.Apply(look.Split(' ')[0], a.key);
                var ground = On(Colors.Black, "Ground");
                var page = On(ground, "Page");
                var card = On(ground, "Surface");
                var bad = new List<string>();
                void Need(string text, Color on, string where)
                {
                    var r = Ratio(((SolidColorBrush)Theme.Brush(text)).Color, on);
                    if (r < 4.5) bad.Add($"{text} on {where} {r:0.00}");
                }
                foreach (var t in new[] { "Ink", "Ink2", "Ink3", "Rust", "Critical", "High", "Medium", "Ok", "Info" })
                {
                    Need(t, ground, "the ground"); Need(t, page, "the page"); Need(t, card, "a card"); Need(t, Over(card, Color.FromArgb((byte)Math.Ceiling(255 * (look == "glass" ? Ellis.Controls.GlowCard.Brightest : 0)), 255, 255, 255)), "a card with light on it"); Need(t, On(ground, "Side"), "the menu");
                    foreach (var f in new[] { "Float", "Sheet" }) if (t != "Ink3" || f != "Float") Need(t, On(ground, f), f);
                }
                foreach (var f in new[] { "Raised", "Raised2", "Face", "Sel", "Hover", "Field" }) { Need("Ink", On(card, f), f); Need("Ink2", On(card, f), f); }
                foreach (var t in new[] { "Rust", "Critical", "High", "Medium", "Ok" }) Need(t, On(card, t + "Soft"), "its own badge");
                Need("OnMain", On(card, "Main"), "the main button"); Need("OnMain", On(card, "Main", true), "the main button's foot"); Need("OnMain", Theme.Color("MainHover"), "the main button under the mouse"); Need("OnRust", Theme.Color("Rust"), "a number in the menu");
                Need("Head", ground, "the ground"); Need("Head", card, "a card"); Need("Head", On(ground, "Sheet"), "Sheet");
                Check($"{look} in {a.name} can be read", bad.Count == 0, string.Join(", ", bad));
            }
        // Windows' contrast themes: their colours (those of Windows 11) in place of every look's
        var contrast = typeof(Theme).GetField("ContrastForPictures", Any);
        Check("a contrast theme can be tried", contrast != null);
        foreach (var (name, c) in new[] { ("Aquatic", new[] { "#202020", "#ffffff", "#75e9fc" }), ("Desert", new[] { "#fffaef", "#3d3d3d", "#1c5e75" }), ("Dusk", new[] { "#2d3236", "#ffffff", "#70ebde" }), ("Night sky", new[] { "#000000", "#ffffff", "#8080ff" }) })
            foreach (var look in new[] { "terminal", "windows", "glass", "modern", "legacy" })
            {
                contrast?.SetValue(null, c);
                Theme.Apply(look);
                var window = (Color)ColorConverter.ConvertFromString(c[0]);
                var bad = new List<string>();
                foreach (var f in new[] { "Ground", "Side", "Page", "Surface", "Float", "Sheet", "Face", "Field", "Raised", "Raised2", "Sel", "Hover" })
                    foreach (var t in new[] { "Ink", "Ink2", "Ink3", "Head", "Critical", "High", "Medium", "Ok", "Info" })
                        if (Ratio(Theme.Color(t), On(window, f)) is var r and < 4.5 || Theme.Brush(f) is not SolidColorBrush) bad.Add($"{t} on {f}");
                foreach (var f in new[] { "Ground", "Page", "Surface", "Sheet" }) if (Ratio(Theme.Color("Rust"), On(window, f)) < 4.5) bad.Add("Rust on " + f);
                foreach (var (t, f) in new[] { ("OnRust", "Rust"), ("OnMain", "Main"), ("OnMain", "MainHover"), ("OnDanger", "Danger") }) if (Ratio(Theme.Color(t), On(window, f)) < 4.5) bad.Add(t + " on " + f);
                foreach (var e in new[] { "Rim", "Edge", "Stroke", "Foot", "Line" }) if (Ratio(Theme.Color(e), window) < 3) bad.Add("the edge " + e);
                Check($"{look} gives way to the contrast theme {name}", bad.Count == 0 && Theme.Color("Ink").Equals((Color)ColorConverter.ConvertFromString(c[1])) && Theme.Current == look, string.Join(", ", bad));
            }
        contrast?.SetValue(null, null);
        night?.SetValue(null, false); Theme.Reapply();
        Check("... and comes back when it is switched off", Theme.Current == "legacy" && Theme.Color("Paper") == (Color)ColorConverter.ConvertFromString("#f6f4ef"), Theme.Color("Paper"));
        // the Windows look follows Windows' light and dark mode
        night?.SetValue(null, false); Theme.Apply("windows"); var day = Theme.Color("Surface");
        night?.SetValue(null, true); Theme.Apply("windows");
        Check("the Windows look is light by day and dark by night", day.R > 200 && Theme.Color("Surface").R < 80, day + " " + Theme.Color("Surface"));
        Theme.Apply("terminal"); var screen = Theme.Color("Surface");
        night?.SetValue(null, false); Theme.Apply("terminal");
        Check("... and so is Terminal", screen.R < 30 && Theme.Color("Surface").R > 200, screen + " " + Theme.Color("Surface"));
        night?.SetValue(null, null);
    }

    static void Tray(Ellis.MainWindow w)
    {
        void Click() { ((IReadOnlyList<TrayIcon.Item>)w.GetType().GetMethod("TrayMenu", Any).Invoke(w, null))[1].Click(); Pump(400); }
        Answer("set_realtime", """{"ok":false,"error":"cancelled"}""");
        Notices.Clear();
        int before = Calls("set_realtime");
        Click();
        Check("Pause protection in the tray asks the engine", Calls("set_realtime") == before + 1);
        Check("answering No to it is not an error", Notices.Count == 0, string.Join(" | ", Notices));
        Answer("set_realtime", """{"ok":false,"error":"no such thing"}""");
        Click();
        Check("a real error is told, with what failed", Notices.Count == 1 && Notices[0].text.Contains("Could not switch real-time protection off") && Notices[0].text.Contains("no such thing"), string.Join(" | ", Notices));

        Answer("set_realtime", """{"ok":true,"on":true}""");
        var real = S.State.ToJsonString();
        void State(bool agreed)                        // through the engine: the state is read again from time to time
        {
            var st = Obj(real);
            st["realtime_on"] = false; st["rules_agreed"] = agreed;
            Answer("get_state", st.ToJsonString());
            Wait(S.RefreshState());
        }
        State(false);
        before = Calls("set_realtime");
        Click();
        Check("Resume protection does not start anything before the rules are agreed", Calls("set_realtime") == before, Calls("set_realtime") - before);
        State(true);
        Click();
        Check("... and does afterwards", Calls("set_realtime") == before + 1, Calls("set_realtime") - before);
        Answer("get_state", real);
        Wait(S.RefreshState());
        Notices.Clear();
    }

    static void Unseen(Ellis.MainWindow w, RealtimeView v)
    {
        void Alert(int i) => S.HandleEvent(Obj($$"""{"type":"rt_event","item":{"id":"u{{i}}","level":"high","title":"alert {{i}}","path":""} }"""));
        void OnScreen(bool on)
        {
            var m = Method(w, "OnScreen");
            if (m == null) Check("the window tells the store whether it is on screen", false); else m.Invoke(w, new object[] { on });
            Motion.Set(on);         // as Motion.Watch does for a window that is really there
        }
        // she is there only for who switched her on
        Check("Akari is not in the menu by herself", !Buddy.Shown && ((FrameworkElement)Field(w, "_buddy")).Visibility == Visibility.Collapsed);
        Pending.Stage("ui_buddy", true);
        Check("... and comes as soon as she is switched on", Buddy.Shown);
        // a low window: Akari gets smaller so that the whole menu fits; in a very low one she goes, and the menu scrolls to the open page
        var all = (FrameworkElement)w.Content;
        var akari = (FrameworkElement)Field(w, "_buddy");
        var here = ((Dictionary<string, RadioButton>)Field(w, "_nav"))["settings"];
        foreach (var high in new[] { 780, 530, 505, 400, 505, 780 })
        {
            w.Go("overview"); Pump(50);
            for (var i = 0; i < 2; i++) { all.Measure(new Size(960, high)); all.Arrange(new Rect(0, 0, 960, high)); all.UpdateLayout(); }
            w.Go("settings"); Pump(100); all.UpdateLayout();
            DependencyObject up = here;
            while (up is not (null or ScrollViewer)) up = VisualTreeHelper.GetParent(up);
            var menu = up as ScrollViewer;
            double end = menu == null ? 0 : here.TranslatePoint(new Point(0, here.ActualHeight), menu).Y, size = akari.Visibility == Visibility.Visible ? akari.Height : 0;
            Check("the open page can be seen in the menu of a window " + high + " high", menu != null && end <= menu.ActualHeight + 1, end + " of " + menu?.ActualHeight);
            Check("... which scrolls only when it is very low", menu?.ScrollableHeight > 0 == high < 450, menu?.ScrollableHeight);
            Check("... and Akari takes what is left", high > 700 ? size == 112 : high > 450 ? size is 0 or >= 48 and < 112 : size == 0, size);
        }
        Pending.Discard();
        Check("... and goes when that is taken back", !Buddy.Shown && akari.Visibility == Visibility.Collapsed);
        var log = (RadioButton)Field(v, "_tabLog");
        w.Go("realtime");
        Check("going to the page clears the count", S.UnseenAlerts == 0, S.UnseenAlerts);
        Alert(1);
        Pump(200);
        Check("an alert is counted while Ellis is hidden on the Real-time page", S.UnseenAlerts == 1, S.UnseenAlerts);
        Check("... and shown in the sidebar", ((Dictionary<string, TextBlock>)Field(w, "_navN"))["realtime"].Text == "1");
        OnScreen(true);
        Check("opening the window on the Protection tab keeps the count", S.UnseenAlerts == 1, S.UnseenAlerts);
        log.IsChecked = true;
        Check("looking at the event log clears it", S.UnseenAlerts == 0, S.UnseenAlerts);
        Alert(2);
        Check("an alert the open log shows is not counted", S.UnseenAlerts == 0, S.UnseenAlerts);
        OnScreen(false);
        Alert(3);
        Check("with the log open behind a hidden window it is", S.UnseenAlerts == 1, S.UnseenAlerts);
        OnScreen(true);
        Check("and opening the window shows the log, so the count goes", S.UnseenAlerts == 0, S.UnseenAlerts);
        Motion.Set(false);
        Alert(5);
        Check("an alert behind a game counts, also with the log open", S.UnseenAlerts == 1, S.UnseenAlerts);
        Motion.Set(true);
        Check("... until the log can be seen again", S.UnseenAlerts == 0, S.UnseenAlerts);
        w.Go("overview");
        Alert(4);
        Check("on another page alerts count as before", S.UnseenAlerts == 1, S.UnseenAlerts);
        OnScreen(false);
    }

    static void Names(ScanView scan, RealtimeView rt)
    {
        foreach (Button b in (IEnumerable<Button>)Field(scan, "_pickBtns"))
            Check("a scan button has a name", PeerName(b).Length > 0, PeerName(b));
        var threat = ((IEnumerable<Button>)Field(scan, "_pickBtns")).First();
        Check("... and its explanation", PeerName(threat).Contains("hreat") && PeerHelp(threat).Length > 20, PeerName(threat) + " / " + PeerHelp(threat));

        var wv = new WelcomeView(() => { });
        ((Task)Method(wv, "LoadHarden").Invoke(wv, null)).ContinueWith(_ => { });
        Pump(500);
        var boxes = new List<ToggleButton>();
        void Walk(DependencyObject d)
        {
            foreach (var c in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>()) { if (c is ToggleButton t) boxes.Add(t); Walk(c); }
        }
        Walk(wv);
        var none = boxes.Where(b => PeerName(b).Length == 0).ToList();
        Check("every choice of the first-run pages has a name", boxes.Count >= 12 && none.Count == 0, none.Count + " of " + boxes.Count + " without");
        var rtBox = (CheckBox)Field(wv, "_rt");
        Check("... its title", PeerName(rtBox) == "Turn on real-time protection" && PeerHelp(rtBox).StartsWith("Recommended"), PeerName(rtBox) + " / " + PeerHelp(rtBox));
        // (an explanation that is changed after its box was made: the folder that this PC does not have)
        var one = (CheckBox)((System.Collections.IEnumerable)Field(wv, "_folders")).Cast<System.Runtime.CompilerServices.ITuple>().Last()[1];
        Check("a changed explanation is read out as changed", PeerHelp(one).StartsWith("No OneDrive folder"), PeerHelp(one));
        var seen = new List<string>();
        void Words(DependencyObject d) { foreach (var c in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>()) { if (c is TextBlock t) seen.Add(t.Text); Words(c); } }
        Words(one);
        Check("... with the words that stand there", seen.Contains(PeerHelp(one)), string.Join(" | ", seen));

        S.HandleEvent(Obj("""{"type":"scan_start","label":"Scan","total":2}"""));
        S.HandleEvent(Obj("""{"type":"scan_result","item":{"id":"n1","path":"C:\\x\\invoice.exe","name":"invoice.exe","level":"critical","score":90}}"""));
        S.HandleEvent(Obj("""{"type":"scan_result","item":{"id":"n2","path":"","level":"medium"}}"""));
        S.HandleEvent(Obj("""{"type":"scan_done","counts":{"critical":1,"medium":1},"files":2,"seconds":1}"""));
        scan.Render(new HashSet<string> { "scan" });
        string Rows(object grid, string field) => string.Join(" | ", ((DataGrid)Field(grid, field)).Items.Cast<object>().Select(x => x.ToString()));
        var rows = Rows(Field(scan, "_grid"), "G");
        Check("a scan result is read out as its file and risk", rows.Contains("invoice.exe, Critical") && !rows.Contains("Ellis.Views"), rows);
        S.State["rt"] = null;
        Method(rt, "RenderRtLog").Invoke(rt, null);
        var evs = Rows(Field(rt, "_grid"), "_dg");
        Check("an event is read out as its title and risk", evs.Contains("alert 4, High") && !evs.Contains("Ellis.Views"), evs);
    }

    /// <summary>Skip setup keeps the three basics of page 1 (they start ticked), so both the page and the notice say so.</summary>
    static void Skip()
    {
        string Said(bool rt, bool sww, string answer, bool trip = false)
        {
            Answer("finish_onboarding", answer);
            Notices.Clear();
            var wv = new WelcomeView(() => { });
            ((CheckBox)Field(wv, "_rt")).IsChecked = rt;
            ((CheckBox)Field(wv, "_sww")).IsChecked = sww;
            ((CheckBox)Field(wv, "_trip")).IsChecked = trip;
            ((Task)Method(wv, "Finish").Invoke(wv, new object[] { true })).ContinueWith(_ => { });
            Pump(500);
            return Notices.Select(n => n.text).FirstOrDefault(t => t.StartsWith("Setup skipped")) ?? "";
        }
        var all = Said(true, true, """{"ok":true}""");
        Check("Skip setup says what it switched on", all.Contains("real-time protection") && all.Contains("start with Windows"), all);
        var not = Said(true, true, """{"ok":true,"warning":"Could not change the start-up setting"}""");
        Check("... but not what could not be switched on", not.Contains("real-time protection") && !not.Contains("start with Windows"), not);
        var off = Said(false, false, """{"ok":true}""");
        Check("... and says when protection is off", off.Contains("Real-time protection is off") && !off.Contains("tripwire"), off);
        var alone = Said(false, false, """{"ok":true}""", true);
        Check("... and does not call the tripwire on without it", !alone.Contains("Switched on") && alone.Contains("tripwire is not running"), alone);
        var three = Said(true, false, """{"ok":true}""", true);
        Check("... but with it", three.Contains("Switched on: real-time protection and the ransomware tripwire."), three);
        var failed = Said(true, true, """{"ok":false,"error":"no"}""");
        Check("... and claims nothing when it could not be saved", failed.Length > 0 && !failed.Contains("on:") && !failed.Contains("protection is"), failed);

        var texts = new List<string>();
        void Walk(DependencyObject d) { foreach (var c in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>()) { if (c is TextBlock t) texts.Add(t.Text); Walk(c); } }
        Walk(new WelcomeView(() => { }));
        Check("the first page says what Skip setup saves", texts.Any(t => t.Contains("Skip setup") && t.Contains("ticked")));
        Check("... and does not say that nothing is saved before Finish", !texts.Any(t => t.Contains("None of these choices is saved until")));
    }

    /// <summary>Three pages, and the other five for who asks. What was not shown is not saved.</summary>
    static void ShortSetup()
    {
        Answer("finish_onboarding", """{"ok":true}""");
        Answer("harden_status", """{"managed":true}""");
        string Step(WelcomeView v) => Text(v, "_stepText");
        void Next(WelcomeView v) { Method(v, "NextClick").Invoke(v, null); Pump(100); }
        int Shown(WelcomeView v) { var p = (List<FrameworkElement>)Field(v, "_pages"); return p.FindIndex(x => x.Visibility == Visibility.Visible) + 1; }
        List<string> Saved(int from) => ((JsonArray)Wait(_engine.Call("test_calls", "set_setting"))["args"]).Skip(from).Select(a => a[0].ToString()).ToList();

        var wv = new WelcomeView(() => { });
        Check("set-up has three steps", Step(wv) == "Step 1 of 3", Step(wv));
        Next(wv); Next(wv);
        Check("... and the third is the last", Step(wv) == "Step 3 of 3" && Shown(wv) == 7 && (string)((Button)Field(wv, "_next")).Content == "Finish setup", Step(wv) + ", page " + Shown(wv));
        int rows = ((StackPanel)Field(wv, "_summary")).Children.Count;
        Check("... it lists only what was asked", rows == 5, rows);
        int before = Calls("set_setting");
        Next(wv); Pump(500);
        var saved = Saved(before);
        Check("... and only that is saved", string.Join(",", saved) == "watch_folders", string.Join(",", saved));

        wv = new WelcomeView(() => { });
        Next(wv); Next(wv);
        ((Button)Field(wv, "_more")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
        Pump(100);
        Check("the other steps are one press away", Step(wv) == "Step 3 of 7" && Shown(wv) == 3, Step(wv) + ", page " + Shown(wv));
        Method(wv, "Go").Invoke(wv, new object[] { 7 });
        Check("... with their part of the list", ((StackPanel)Field(wv, "_summary")).Children.Count == 9, ((StackPanel)Field(wv, "_summary")).Children.Count);
        Check("... and are not offered again", ((FrameworkElement)Field(wv, "_moreBox")).Visibility == Visibility.Collapsed);
        before = Calls("set_setting");
        Next(wv); Pump(500);
        saved = Saved(before);
        Check("... and are saved", !saved.Contains("daily_tasks") && saved.Contains("online") && saved.Contains("watch_folders"), string.Join(",", saved));
    }

    static void MainButton(OverviewView home)
    {
        void Press(string f) { ((Button)Field(home, f)).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); Pump(300); }
        var more = (FrameworkElement)Field(home, "_more");
        Check("Home shows one check, not three", more.Visibility == Visibility.Collapsed);
        Press("_actMore");
        Check("... and the others on request", more.Visibility == Visibility.Visible);
        Press("_actMore");
        Check("... which closes again", more.Visibility == Visibility.Collapsed);

        S.HandleEvent(Obj("""{"type":"scan_done","counts":{},"files":2,"seconds":1}"""));
        S.Pc = Obj("""{"running":false}""");
        home.Render(new HashSet<string> { "overview" });
        Answer("check_pc", """{"ok":true}""");
        int n = Calls("check_pc");
        Press("_actPc");
        Check("the main button checks the PC", Calls("check_pc") == n + 1);
        home.Render(new HashSet<string> { "overview" });
        Check("... once", J.Bool(S.Pc, "running") && !((Button)Field(home, "_actPc")).IsEnabled);
        S.Pc = Obj("""{"running":false}""");
        Answer("check_pc", """{"ok":false,"error":"Wait for it"}""");
        Notices.Clear();
        home.Render(new HashSet<string> { "overview" });
        Press("_actPc");
        Check("... and says why it did not", Notices.Any(x => x.text.Contains("Wait for it")) && !J.Bool(S.Pc, "running"));
    }

    static void WhatToDo(ScanView scan, CheckView check)
    {
        string For(string json) => Advice.ForFile(Obj(json));
        Check("a dangerous file: do not open it", For("""{"level":"critical"}""").StartsWith("Do not open it.") && For("""{"level":"high"}""").StartsWith("Do not open it."));
        Check("a suspicious one: be careful", For("""{"level":"medium"}""").StartsWith("Be careful"));
        Check("a quarantined one: nothing", For("""{"level":"critical","quarantined":true}""").StartsWith("Nothing more to do."));
        Check("an allowed one: nothing", For("""{"level":"low","allowed":true}""").StartsWith("Nothing to do."));
        Check("a clean one is not called safe", For("""{"level":"low"}""") is var c && c.StartsWith("Nothing to do.") && !c.Contains("safe"), For("""{"level":"low"}"""));
        Check("a file that was not read is not called clean", For("""{"level":"low","incomplete":true}""").Contains("could not check") && For("""{"level":"low","error":"x"}""").Contains("could not check"));
        Check("... but a risky one stays risky", For("""{"level":"high","incomplete":true}""").StartsWith("Do not open it."));

        List<string> Words(object view)
        {
            var o = new List<string>();
            void Walk(DependencyObject d)
            {
                foreach (var x in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>())
                {
                    if (x is TextBlock t) o.Add(t.Text);
                    else if (x is Button b) { o.Add("[" + b.Content + "]"); continue; }
                    Walk(x);
                }
            }
            Walk((DependencyObject)Field(view, "_detail"));
            return o;
        }
        var it = Obj("""{"id":"w1","path":"C:\\x\\invoice.exe","name":"invoice.exe","level":"critical","score":90,"sha256":"00","reasons":[[45,"a made-up reason"]]}""");
        Method(scan, "ScanDetail").Invoke(scan, new object[] { new List<JsonObject> { it } });
        var w = Words(scan);
        int todo = w.FindIndex(x => x.StartsWith("Do not open it.")), q = w.IndexOf("[Quarantine]"), why = w.IndexOf("Why"), look = w.IndexOf("[Show in folder]");
        Check("a result says first what to do, then why", todo >= 0 && todo < q && q < why && why < look, string.Join(" | ", w));
        var f = Obj("""{"id":"w2","title":"A finding","level":"medium","area":"Start-up","detail":"The details","fix":"Do this"}""");
        Method(check, "CheckDetail").Invoke(check, new object[] { new List<JsonObject> { f } });
        w = Words(check);
        Check("... and so does a finding", w.IndexOf("What to do") >= 0 && w.IndexOf("What to do") < w.IndexOf("Detail"), string.Join(" | ", w));
        f.Remove("fix");
        Method(check, "CheckDetail").Invoke(check, new object[] { new List<JsonObject> { f } });
        Check("... also one without advice of its own", Words(check).Contains(Advice.ForFinding(f)));
    }

    /// <summary>Everything that can be reached with the Tab key, on every page, says to a screen reader what it is.</summary>
    static void EverythingHasAName(Ellis.MainWindow w, Func<string, FrameworkElement> view)
    {
        static IEnumerable<Control> Controls(DependencyObject d, HashSet<DependencyObject> seen)
        {
            if (!seen.Add(d)) yield break;
            if (d is Control c && (c is ButtonBase or ComboBox or TextBox or PasswordBox or Expander or DataGrid or Slider) && c.TemplatedParent == null && c.Focusable) yield return c;
            foreach (var k in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>()) foreach (var x in Controls(k, seen)) yield return x;
            if (d is Visual) for (int i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++) foreach (var x in Controls(VisualTreeHelper.GetChild(d, i), seen)) yield return x;
        }
        var pages = new List<(string, FrameworkElement)>();
        foreach (var k in ViewKeys.All) { w.Go(k); Pump(250); pages.Add((k, view(k))); }
        pages.Add(("set-up", new WelcomeView(() => { })));
        pages.Add(("terms", new AgreeView(() => { })));
        pages.Add(("window", (FrameworkElement)w.Content));
        int n = 0;
        foreach (var (k, page) in pages)
        {
            var all = Controls(page, new()).ToList();
            n += all.Count;
            var mute = all.Where(c => PeerName(c).Trim() == "").Select(c => c.GetType().Name + " " + (c.Tag as string ?? c.ToolTip as string ?? c.Name)).ToList();
            Check("every control has a name: " + k, all.Count > 0 && mute.Count == 0, all.Count + " controls, without a name: " + string.Join(", ", mute));
            var signs = all.Where(c => PeerName(c).Trim() is { Length: > 0 } s && !s.Any(char.IsLetterOrDigit)).Select(c => PeerName(c)).ToList();
            Check("... not only a sign: " + k, signs.Count == 0, string.Join(" ", signs));
        }
        Check("... and there are many", n > 100, n);
    }

    static void Size(Ellis.MainWindow w)
    {
        Check("larger text needs room", TextSize.Fit(1.3, 1920, 1040) == 1.3 && TextSize.Fit(1.3, 1280, 672) == 1.2 && TextSize.Fit(1.3, 960, 492) == 1,
            TextSize.Fit(1.3, 1920, 1040) + " " + TextSize.Fit(1.3, 1280, 672) + " " + TextSize.Fit(1.3, 960, 492));
        var root = (FrameworkElement)w.Content;
        double Shown() => root.LayoutTransform.Value.M11;
        var work = typeof(SystemParameters).GetField("_workArea", BindingFlags.NonPublic | BindingFlags.Static);
        _ = SystemParameters.WorkArea;
        var real = work.GetValue(null);
        try
        {
            work.SetValue(null, new Rect(0, 0, 1920, 1040));
            Pending.Stage("ui_size", "xlarge");
            Check("a chosen text size shows at once", TextSize.Factor == 1.3 && Shown() == 1.3 && w.MinWidth == 980 * 1.3, Shown() + ", at least " + w.MinWidth);
            Check("... and is named in the question", Pending.Describe("ui_size", JsonValue.Create("xlarge")) == ("Change", "text size to Extra large"));
            var ask = new SheetWindow("Title", new object[] { "Text" }, "Yes", false, true);
            Check("... a question is as large", ask.Width == 480 * 1.3 && ((FrameworkElement)((Panel)ask.Content).Children[0]).LayoutTransform.Value.M11 == 1.3, ask.Width);
            ask.Close();
            Check("... and a tooltip", ((ScaleTransform)Application.Current.Resources["TextScale"]).ScaleX == 1.3);
            Pending.Discard();
            Check("... and goes back when discarded", TextSize.Factor == 1 && Shown() == 1 && w.MinWidth == 980, Shown());
            TextSize.Apply("huge");
            Check("a size from another version is the normal one", TextSize.Factor == 1);
        }
        finally { work.SetValue(null, real); }
    }

    /// <summary>The settings that are to be seen, by their label.</summary>
    static List<string> Seen(SettingsView v)
    {
        var o = new List<string>();
        foreach (var p in (System.Collections.IEnumerable)Field(v, "_parts"))
        {
            bool body = ((FrameworkElement)Field(p, "Body")).Visibility == Visibility.Visible;
            foreach (System.Runtime.CompilerServices.ITuple r in (System.Collections.IEnumerable)Field(p, "Rows"))
                if (body && ((FrameworkElement)r[1]).Visibility == Visibility.Visible) o.Add((string)r[0]);
        }
        return o;
    }

    static void Finder(Ellis.MainWindow w, SettingsView v)
    {
        w.Go("settings");
        Pump(300);
        var tabs = (Dictionary<string, RadioButton>)Field(v, "_tabs");
        var find = (TextBox)Field(v, "_find");
        var all = new List<string>();
        foreach (var t in tabs.Values) { t.IsChecked = true; var s = Seen(v); Check("the tab " + t.Content + " has settings", s.Count > 0); all.AddRange(s); }
        int rows = ((System.Collections.IEnumerable)Field(v, "_parts")).Cast<object>().Sum(p => ((System.Collections.ICollection)Field(p, "Rows")).Count);
        Check("every setting is on one tab", all.Count == rows && all.Distinct().Count() == rows && rows > 20, all.Count + " of " + rows);
        foreach (var label in SettingsView.FullOnly) Check("the simple view names a setting that exists: " + label, all.Contains(label));

        tabs["general"].IsChecked = true;
        find.Text = "REWIND disk";
        Check("the search looks on every tab, for every word", Seen(v).Contains("Disk space Rewind may use") && Seen(v).Count <= 3, string.Join(" | ", Seen(v)));
        find.Text = "font";
        Check("... also for other words", Seen(v).Contains("Text size"), string.Join(" | ", Seen(v)));
        find.Text = "small screen its pages still fit";
        Check("... and in what is said about a setting", string.Join("", Seen(v)) == "Text size", string.Join(" | ", Seen(v)));
        find.Text = "abuse.ch Auth-Key";
        Check("... and in its name", Seen(v).Contains("abuse.ch Auth-Key"), string.Join(" | ", Seen(v)));
        find.Text = "xyzzy";
        Check("... and says when nothing fits", Seen(v).Count == 0 && Text(v, "_none").Contains("xyzzy"), Text(v, "_none"));
        ((RadioButton)tabs["about"]).IsChecked = true;
        Check("a tab ends the search", find.Text == "" && Seen(v).Contains("Settings file") && !Seen(v).Contains("Text size"), string.Join(" | ", Seen(v)));
        Method(v, "ScrollToCenter").Invoke(v, new[] { Field(v, "_tzRow") });
        Pump(300);
        Check("a jump from another page opens the tab", tabs["checks"].IsChecked == true && Seen(v).Contains("Time zone for the weekly check"));
        find.Text = "colour";
        Method(v, "ScrollToCenter").Invoke(v, new[] { Field(v, "_weeklyRow") });
        Check("... also during a search", find.Text == "" && Seen(v).Contains("Run weekly check"), string.Join(" | ", Seen(v)));
        tabs["general"].IsChecked = true;
    }

    static void Simple(Ellis.MainWindow w, ScanView scan, SettingsView set, RealtimeView rt)
    {
        foreach (var k in new[] { "aegis", "prevalence" }) S.State["settings"][k] = true;      // as Ellis comes
        void Choose(string v) { S.State["settings"]["ui_view"] = v; Ease.Look(); Pump(300); }
        var nav = (Dictionary<string, RadioButton>)Field(w, "_nav");
        string Menu() => string.Join(",", nav.Where(x => x.Value.Visibility == Visibility.Visible).Select(x => x.Key));
        string Words(DependencyObject d)
        {
            var sb = new System.Text.StringBuilder();
            void Walk(DependencyObject x)
            {
                foreach (var c in LogicalTreeHelper.GetChildren(x)) { if (c is TextBlock { Text.Length: > 0 } t) sb.Append(t.Text).Append('|'); else if (c is System.Windows.Documents.Run r) sb.Append(r.Text).Append('|'); else if (c is Button b) sb.Append('[').Append(b.Content).Append("]|"); else if (c is DependencyObject o) Walk(o); }
            }
            Walk(d);
            return sb.ToString();
        }
        var risky = Obj("""{"id":"s1","path":"C:\\x\\invoice.exe","name":"invoice.exe","level":"critical","score":91,"verdict":"Very high risk","sha256":"abcd12","reasons":[[45,"a made-up reason"]]}""");
        string Detail() { Method(scan, "ScanDetail").Invoke(scan, new object[] { new List<JsonObject> { risky } }); return Words((DependencyObject)Field(scan, "_detail")); }
        var quar = (QuarantineView)Method(w, "ViewFor").Invoke(w, new object[] { "quarantine" });
        var kept = Obj("""{"id":"q-0001","name":"invoice.exe","original_path":"C:\\x\\invoice.exe","level":"critical","score":91,"verdict":"Very high risk","sha256":"abcd12","reasons":[[45,"a made-up reason"]]}""");
        string Kept() { Method(quar, "QDetail").Invoke(quar, new object[] { new List<JsonObject> { kept } }); return Words((DependencyObject)Field(quar, "_detail")); }
        S.GateHeld = 0; S.GateLocked = 0;
        w.Go("overview");
        Choose("full");
        var all = Kept();
        Check("the full view of a quarantined file has the numbers", all.Contains("91 / 100") && all.Contains("abcd12") && all.Contains("q-0001") && all.Contains("[Look up hash]"), all);
        Check("the full view has every page", nav.Count == 9 && Menu().Split(',').Length == 9, Menu());
        var full = Detail();
        Check("... and the numbers", full.Contains("91 / 100") && full.Contains("+45") && full.Contains("abcd12") && full.Contains("[Look up hash]"), full);

        Choose("simple");
        Check("the simple view leaves two pages out", !Menu().Contains("harden") && !Menu().Contains("blocked") && Menu().Split(',').Length == 7, Menu());
        var few = Detail();
        Check("... and the numbers", !few.Contains("/ 100") && !few.Contains("+45") && !few.Contains("abcd12") && !few.Contains("hash"), few);
        Check("... but no risk, reason or button to act", few.Contains("Critical") && few.Contains("Very high risk") && few.Contains("a made-up reason") && few.Contains("[Quarantine]") && few.Contains("[Allow]"), few);
        var less = Kept();
        Check("... nor those of a quarantined file", !less.Contains("/ 100") && !less.Contains("abcd12") && !less.Contains("q-0001") && !less.Contains("hash") && !less.Contains("SHA"), less);
        Check("... but why, and what can be done", less.Contains("Critical") && less.Contains("a made-up reason") && less.Contains("[Restore]") && less.Contains("[Delete permanently]"), less);
        var cols = ((DataGrid)Field(Field(scan, "_grid"), "G")).Columns;
        Check("... the list has no column of points", cols.Count(c => c.Visibility == Visibility.Collapsed) == 1);
        S.GateHeld = 1; S.Mark("navn"); Pump(200);
        Check("a paused program brings its page back", Menu().Contains("blocked"), Menu());
        S.GateHeld = 0; S.Mark("navn"); Pump(200);
        w.Go("harden");
        Check("an open page is in the menu", Menu().Contains("harden"), Menu());
        w.Go("settings");
        Check("... as long as it is open", !Menu().Contains("harden"), Menu());
        var tabs = (Dictionary<string, RadioButton>)Field(set, "_tabs");
        tabs["checks"].IsChecked = true;
        Check("the simple view leaves settings out and says so", !Seen(set).Contains("Aegis learned check") && ((FrameworkElement)Field(set, "_hidden")).Visibility == Visibility.Visible);
        void Set(string k, JsonNode v) { S.State["settings"][k] = v; Ease.Look(); S.Mark("settings"); Pump(250); }
        foreach (var (label, key, off, on) in new (string, string, JsonNode, JsonNode)[] { ("Online reputation look-ups", "online", false, true), ("Aegis learned check", "aegis", true, false),
            ("Spectre: new and rare programs", "prevalence", true, false), ("Disk space Rewind may use", "rewind", false, true),
            ("Save camera RAW photos too", "rewind_raw", false, true), ("VirusTotal API key", "has_vt_key", false, true),
            ("Trusted command launchers", "trusted_launchers", "", "Example, Inc.") })
        {
            tabs[label.StartsWith("Disk") || label.StartsWith("Save") || label.StartsWith("Trusted") ? "protection" : label.StartsWith("Virus") ? "updates" : "checks"].IsChecked = true;
            Set(key, off.DeepClone());
            bool before = Seen(set).Contains(label);
            Set(key, on.DeepClone());
            Check("a setting in use is never left out: " + label, !before && Seen(set).Contains(label), before + " " + string.Join(" | ", Seen(set)));
            Set(key, off.DeepClone());
        }
        tabs["updates"].IsChecked = true;
        Check("the key that Ellis recommends is there", Seen(set).Contains("abuse.ch Auth-Key"), string.Join(" | ", Seen(set)));
        tabs["general"].IsChecked = true;
        Actions.OpenSetting("VirusTotal API key");
        Pump(300);
        Check("a button leads to a setting that is left out", tabs["updates"].IsChecked == true && Seen(set).Contains("VirusTotal API key"), string.Join(" | ", Seen(set)));
        tabs["checks"].IsChecked = true;
        ((TextBox)Field(set, "_find")).Text = "aegis learned";
        Check("... which the search finds", Seen(set).Contains("Aegis learned check"), string.Join(" | ", Seen(set)));
        ((TextBox)Field(set, "_find")).Text = "";
        S.State["layers"] = JsonNode.Parse("""[{"name":"Sentinel","role":"Behaviour monitoring","can":"detects","state":"on","what":"It watches."}]""");
        Method(rt, "RenderLayers").Invoke(rt, null);
        var layers = Words((DependencyObject)Field(rt, "_layers"));
        Check("the protection layers go by what they do", layers.Contains("Behaviour monitoring") && !layers.Contains("Sentinel"), layers);

        Check("a sentence says what a part does", Ease.Plain("Gatekeeper is off. X, so Gatekeeper is not running; Rewind is off.")
            == "The pause on risky programs is off. X, so the pause on risky programs is not running; the saving of earlier versions is off.",
            Ease.Plain("Gatekeeper is off. X, so Gatekeeper is not running; Rewind is off."));
        w.Go("blocked");
        var blocked = (BlockedView)((Dictionary<string, FrameworkElement>)Field(w, "_views"))["blocked"];
        int Cautions(string held)
        {
            Answer("gate_status", "{\"ok\":true,\"mode\":\"block\",\"realtime_on\":true,\"programs_watch\":true,\"held\":[" + held + "],\"locked\":[],\"allowed\":[]}");
            _ = S.RefreshGate();
            Pump(300);
            blocked.Render(new HashSet<string> { "blocked" });
            return ((Panel)Field(blocked, "_body")).Children.OfType<Border>().Count(b => b.Child is TextBlock t && Words(b).Contains("completely wrong"));
        }
        Check("the caution comes with a paused program, not with an empty list", Cautions("") == 0 && Cautions("{\"pid\":1,\"name\":\"x.exe\"}") == 1, Cautions(""));
        Cautions("");
        w.Go("settings");

        int n = Calls("set_setting");
        ((Button)Field(w, "_ease")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
        Pump(400);
        Check("the switch below the menu is saved and works at once", Calls("set_setting") == n + 1 && !Ease.Simple && Menu().Contains("harden"), Menu());
    }

    static List<string> ButtonsIn(DependencyObject d)
    {
        var o = new List<string>();
        void Walk(DependencyObject x)
        {
            foreach (var c in LogicalTreeHelper.GetChildren(x).OfType<DependencyObject>()) { if (c is Button b) o.Add(b.Content as string); else Walk(c); }
        }
        Walk(d);
        return o;
    }

    static void Score(OverviewView home, CheckView check)
    {
        var why = (Button)Field(home, "_why");
        var box = (FrameworkElement)Field(home, "_whyBox");
        var rows = (StackPanel)Field(home, "_whyRows");
        void Draw() => home.Render(new HashSet<string> { "overview" });
        S.HandleEvent(Obj("""{"type":"score","score":100,"lowers":[]}"""));
        Draw();
        Check("a full score needs no reasons", why.Visibility == Visibility.Collapsed && box.Visibility == Visibility.Collapsed);
        S.HandleEvent(Obj("""{"type":"score","score":74,"lowers":[{"title":"A is off","level":"high","points":20,"fix":"Do A","page":"firewall"},{"title":"B is off","level":"low","points":6,"fix":"Do B","page":"harden"},{"title":"C","level":"low","points":1,"fix":"","page":""}]}"""));
        Draw();
        Check("a lower one offers them", why.Visibility == Visibility.Visible && box.Visibility == Visibility.Collapsed);
        why.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
        Check("... and shows them", box.Visibility == Visibility.Visible && rows.Children.Count == 4, rows.Children.Count);
        Check("... with the way to the page", string.Join(",", ButtonsIn(rows)) == "Open Windows Security,Open Harden Windows", string.Join(",", ButtonsIn(rows)));
        var first = rows.Children[0];
        Draw();
        Check("... which stay when Home is drawn again", ReferenceEquals(first, rows.Children[0]));
        int n = Calls("open_settings");
        void Find(DependencyObject d) { foreach (var c in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>()) { if (c is Button b) { b.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); return; } Find(c); } }
        Find(first);
        Pump(200);
        Check("... and open it", Calls("open_settings") == n + 1);
        why.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
        Check("... and close again", box.Visibility == Visibility.Collapsed);

        List<string> For(string page)
        {
            Method(check, "CheckDetail").Invoke(check, new object[] { new List<JsonObject> { Obj("{\"id\":\"p1\",\"title\":\"A finding\",\"level\":\"medium\",\"fix\":\"Do this\",\"page\":\"" + page + "\"}") } });
            return ButtonsIn((DependencyObject)Field(check, "_detail"));
        }
        Check("a finding has a button to its page", For("windowsupdate").Contains("Open Windows Settings") && For("exclusions").Contains("Open Windows Security") && For("uac").Contains("Open the UAC settings"));
        Check("... if it has one", !For("").Any(b => b != null && b.StartsWith("Open ")), string.Join(",", For("")));
    }

    /// <summary>The shield on Home, the tiles, and the marker in the menu: what moves has to end at the right place.</summary>
    static void Shield(Ellis.MainWindow w, OverviewView home)
    {
        var orb = (Ellis.Controls.Orb)Field(home, "_orb");
        bool Seen(string f) => ((FrameworkElement)Field(orb, f)).Visibility == Visibility.Visible;
        string Sign() => ((System.Windows.Shapes.Path)Field(orb, "_sign")).Data.ToString();
        Color Ink() => ((SolidColorBrush)Field(orb, "_ink")).Color;
        bool moves = SystemParameters.ClientAreaAnimation;
        orb.Set("armed", false); Pump(900);
        var tick = Sign();
        Check("the shield is green when Ellis watches", Ink() == Theme.Color("Ok") && !Seen("_sweep"), Ink());
        orb.Set("armed", true);
        Check("... a light goes round it during a scan", Seen("_sweep") == moves);
        orb.Set("off", false); Pump(900);
        Check("... and it is red and still when protection is off", Ink() == Theme.Color("Critical") && !Seen("_sweep") && Sign() != tick, Ink());
        orb.Set("checking", false); Pump(900);
        Check("... and no tick is shown before anything is known", Ink() == Theme.Color("Info") && Sign() != tick);

        var ring = new Ellis.Controls.Ring();
        for (int i = 0; i < 20; i++) { ring.To(0.74); Pump(5); }          // (Home is drawn again and again meanwhile)
        Pump(900);
        Check("the score's ring ends at the score", Math.Abs(ring.Share - 0.74) < 1e-9, ring.Share);
        ring.To(double.NaN); Pump(900);
        Check("... and is empty without one", ring.Share == 0, ring.Share);
        var t = new TextBlock { Text = "–" };
        Feel.Count(t, 1234);
        Check("a number that is not shown does not count", t.Text == Fmt.Num(1234), t.Text);

        // what Home says to a screen reader, and whether a button keeps the focus while Home is drawn again
        string Name(string f) => System.Windows.Automation.AutomationProperties.GetName((DependencyObject)Field(home, f));
        Method(home, "RenderOverview").Invoke(home, null);
        Check("the tiles on Home say what stands on them", Name("_lastTile").Length > 14 && Name("_quarTile").Contains("item"), Name("_lastTile") + " | " + Name("_quarTile"));
        Check("a change of the protection is read out", System.Windows.Automation.AutomationProperties.GetLiveSetting((DependencyObject)Field(home, "_readout")) == System.Windows.Automation.AutomationLiveSetting.Assertive);
        var attn = (Panel)Field(home, "_attn");
        var row = attn.Children[0];
        Method(home, "RenderOverview").Invoke(home, null);
        Check("what needs attention is not made anew each time", ReferenceEquals(attn.Children[0], row));

        var nav = (Dictionary<string, RadioButton>)Field(w, "_nav");
        var mark = (FrameworkElement)Field(w, "_marker");
        var menu = (FrameworkElement)Field(w, "_menu");
        menu.Measure(new Size(264, 2000)); menu.Arrange(new Rect(0, 0, 264, menu.DesiredSize.Height));
        foreach (var k in new[] { "settings", "overview", "realtime" })
        {
            Method(w, "Go").Invoke(w, new object[] { k }); Pump(700);
            double at = ((TranslateTransform)mark.RenderTransform).Y, line = nav[k].TranslatePoint(new Point(0, 0), menu).Y;
            Check("the menu's marker is at " + k, mark.Visibility == Visibility.Visible && Math.Abs(at - line) < 0.6, at + " and " + line);
        }
        Method(w, "Go").Invoke(w, new object[] { "overview" }); Pump(300);
    }

    /// <summary>A window that is open changes with Windows' light and dark mode, and with a contrast theme.</summary>
    static void Follows(Ellis.MainWindow w)
    {
        var (look, accent) = (Theme.Current, Theme.Accent);
        Color Ground() => ((w.Content as Panel)?.Background as SolidColorBrush)?.Color ?? default;
        try
        {
            Theme.DarkForPictures = false; Theme.Apply("windows"); Theme.Reapply(); Pump(50); var day = Ground();
            Theme.DarkForPictures = true; Theme.Reapply(); Pump(50); var night = Ground();
            Check("an open window follows light and dark", day.R > 200 && night.R < 80 && night.A == 255, day + " " + night);
            typeof(Theme).GetField("ContrastForPictures", Any)?.SetValue(null, new[] { "#000000", "#ffffff", "#8080ff" }); Theme.Reapply(); Pump(50);
            Check("... and a contrast theme", Ground() == Colors.Black, Ground());
        }
        finally { Theme.DarkForPictures = null; typeof(Theme).GetField("ContrastForPictures", Any)?.SetValue(null, null); Theme.Apply(look, accent); Theme.Reapply(); Pump(50); }
    }

    /// <summary>Home and the foot of the menu while something is wrong with the protection, and when the engine has gone quiet.</summary>
    static void Trouble(Ellis.MainWindow w, OverviewView home)
    {
        string Text(string f) => ((TextBlock)Field(home, f)).Text;
        string Foot() => ((TextBlock)Field(w, "_watch")).Text;
        string Tile() => System.Windows.Automation.AutomationProperties.GetName((DependencyObject)Field(home, "_rtTile"));
        void Draw() { Method(home, "RenderOverview").Invoke(home, null); Method(w, "RenderSide").Invoke(w, null); }
        var st = S.State;
        var (on, prot) = (st["realtime_on"]?.DeepClone(), st["protection"]?.DeepClone());
        try
        {
            st["realtime_on"] = true;
            st["protection"] = JsonNode.Parse("""{"state":"partial","problems":["The check of new programs is switched off in Settings."]}""");
            Draw();
            Check("the menu's foot names a problem in words, not only by a colour", Foot().Contains("problem"), Foot());
            Check("Home does not say that everything is checked when it is not", !Text("_rt").Contains("are checked") && Tile().Contains(Text("_rt")), Text("_rt"));
            st["protection"] = JsonNode.Parse("""{"state":"partial","problems":["Ellis could not confirm that an antivirus is active."]}""");
            Draw();
            Check("... but it does when only the antivirus is unknown", Text("_rt").Contains("are checked"), Text("_rt"));
            st["protection"] = JsonNode.Parse("""{"state":"checking","problems":["Checking which antivirus is active."]}""");
            Draw();
            Check("... and waiting for the first answer is no problem", !Foot().Contains("problem"), Foot());
            foreach (var was in new[] { true, false })
            {
                st["realtime_on"] = was;
                st["protection"] = JsonNode.Parse(was ? """{"state":"protected","problems":[]}""" : """{"state":"off","problems":["Real-time protection is off."]}""");
                S.Lost = true;
                Draw();
                Check("without answers Home says that nothing is known, last heard: " + was, Text("_readout") == "Ellis is not answering" && Text("_rtN") == "Not known" && Text("_status").Contains("out of date") && Tile().Contains("Not known"),
                    Text("_readout") + " | " + Text("_status") + " | " + Tile());
                S.Lost = false;
            }
        }
        finally { S.Lost = false; st["realtime_on"] = on; if (prot == null) ((JsonObject)st).Remove("protection"); else st["protection"] = prot; Draw(); }
    }

    /// <summary>With Windows' animations switched off everything is at its place at once. The answer is changed only inside this test
    /// program (what WPF remembers of the setting), never in Windows.</summary>
    static void Still(OverviewView home)
    {
        bool was = SystemParameters.ClientAreaAnimation;                       // (asked first, so that WPF remembers it)
        var kept = typeof(SystemParameters).GetField("_clientAreaAnimation", Any);
        if (kept == null) { Check("WPF still remembers the animation setting where this test looks", false); return; }
        try
        {
            kept.SetValue(null, false);
            Check("the window sees that animations are off", Buddy.ReducedMotion && !Feel.On);
            var orb = (Ellis.Controls.Orb)Field(home, "_orb");
            bool Seen(string f) => ((FrameworkElement)Field(orb, f)).Visibility == Visibility.Visible;
            orb.Set("armed", false);
            Check("... the shield has its colour at once", ((SolidColorBrush)Field(orb, "_ink")).Color == Theme.Color("Ok"));
            orb.Set("armed", true);
            Check("... and no light goes round it", !Seen("_sweep"));
            var ring = new Ellis.Controls.Ring();
            ring.To(0.5);
            Check("... the ring is at its place at once", ring.Share == 0.5 && !ring.HasAnimatedProperties, ring.Share);
            var box = new Border();
            Feel.Enter(box, 0, 20); Feel.Pop(box);
            Check("... nothing comes in from the side or grows", box.Opacity == 1 && !box.HasAnimatedProperties && box.RenderTransform.Value.IsIdentity);
            var from = new StackPanel { Children = { box } };
            Feel.Leave(box, from);
            Check("... what goes is gone at once", from.Children.Count == 0);
        }
        finally { kept.SetValue(null, was); }
    }

    /// <summary>The event log used to keep 3,000 entries and forgot the oldest, whatever they said.</summary>
    static void ManyEvents(RealtimeView view)
    {
        static JsonObject One(int i, string level) => Obj("{\"time\":\"2026-12-31T10:00:00\",\"level\":\"" + level + "\",\"title\":\"event " + i + "\",\"detail\":\"\",\"path\":\"\",\"source\":\"x\",\"id\":\"many" + i + "\"}");
        void Send(int i, string level) => S.HandleEvent(new JsonObject { ["type"] = "rt_event", ["item"] = One(i, level) });
        bool Has(string title) => S.Events.Any(e => J.Str(e, "title") == title);
        // an event is kept as what it says, without the text it was read from (20,000 of those are tens of megabytes)
        var came = Obj("""{"time":"2026-12-30T10:00:00","level":"high","title":"a","detail":"","path":"C:\\x","result_id":null,"past":true,"quarantined":false,"n":7,"more":["x"]}""");
        var held = new Dictionary<string, string>();
        var slim = Store.Slim(came, held);
        Check("a kept event says what it said", slim.ToJsonString() == came.ToJsonString()[..^1] + ",\"_seq\":null}", slim.ToJsonString());
        Check("... and reads the same", J.Str(slim, "title") == "a" && J.Bool(slim, "past") && !J.Bool(slim, "quarantined") && J.Long(slim, "n") == 7);
        // (half of a surrogate pair: not readable as text, and must neither stop the loading nor change what is shown)
        var odd = Obj("""{"title":"e\ud800"}""");
        Check("... also one with a name that is no proper text", J.Str(Store.Slim(Obj("""{"title":"e\ud800"}""")), "title") == J.Str(odd, "title"));
        Check("... it holds no part of what it was read from", !slim["title"].AsValue().TryGetValue(out System.Text.Json.JsonElement _));
        Check("... and words that come twice are held once", ReferenceEquals(J.Str(slim, "title"), J.Str(Store.Slim(came, held), "title")));
        var kept = S.Events.ToList();
        try
        {
            S.Events.Clear();
            Send(0, "critical");
            for (int i = 1; i <= 3100; i++) Send(i, "info");
            Check("the event log does not stop at 3,000", S.Events.Count == 3101 && Has("event 0") && Has("event 1"), S.Events.Count);
            int most = Store.MostEvents;
            S.Events.Clear();
            for (int i = 0; i < most + most / 40; i++) S.Events.Add(One(i, i == 5 ? "critical" : i == 6 ? "warning" : "info"));
            Send(most * 2, "info");
            Check("... of too many the least important go, the oldest first", S.Events.Count == most && Has("event 5") && Has("event 6") && !Has("event 7") && Has("event " + most * 2), S.Events.Count);
            Check("... in the order they came", J.Str(S.Events[0], "title") == "event 5" && J.Str(S.Events[^1], "title") == "event " + most * 2);
            long seq = 0;
            foreach (var e in S.Events) e["_seq"] = --seq;
            var draw = Method(view, "RenderRtLog");
            draw.Invoke(view, null);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < 5; i++) { S.Events.Add(One(-i - 1, "info")); S.Events[^1]["_seq"] = i + 1; draw.Invoke(view, null); }
            Check("... and a new one is shown quickly in a full list", clock.ElapsedMilliseconds < 800, clock.ElapsedMilliseconds + " ms for 5");
            string Said(DependencyObject o) => o is TextBlock t ? t.Text : string.Join(" ", LogicalTreeHelper.GetChildren(o).OfType<DependencyObject>().Select(Said));
            Check("... which says that it is full", Said((DependencyObject)Field(view, "_limit")).Contains("50,000 at most") && Said((DependencyObject)Field(view, "_limit")).Contains("This list is full"));
            S.Events.RemoveRange(9, S.Events.Count - 9);
            draw.Invoke(view, null);
            Check("... and the limit is always named", Said((DependencyObject)Field(view, "_limit")).Contains("50,000 at most") && !Said((DependencyObject)Field(view, "_limit")).Contains("full"));
        }
        finally { S.Events.Clear(); S.Events.AddRange(kept); S.UnseenAlerts = 0; Method(view, "RenderRtLog").Invoke(view, null); }
    }

    static void Clock()
    {
        var sv = new ScanAnimation(_ => Task.FromResult<JsonNode>(new JsonObject { ["ok"] = true }));
        double Secs() => (double)Method(sv, "ElapsedSecs").Invoke(sv, null);
        void Ev(string json) => sv.OnEvent(Obj(json));
        Ev("""{"type":"scan_start","label":"Threat scan","kind":"threat","total":9}""");
        Pump(300);
        double before = Secs();
        Ev("""{"type":"scan_paused","paused":true}""");
        Pump(200);
        Ev("""{"type":"scan_paused","paused":true}""");                      // each pause arrives twice
        Pump(1500);
        double held = Secs();
        Check("the scan clock stands still while paused", held < before + 0.5, before + " then " + held);
        Ev("""{"type":"scan_paused","paused":false}""");
        Pump(100);
        Ev("""{"type":"scan_paused","paused":false}""");
        Pump(500);
        double on = Secs();
        Check("... goes on from there", on > held + 0.3 && on < held + 1.4, held + " then " + on);
        Ev("""{"type":"scan_paused","paused":true}""");
        Pump(800);
        Ev("""{"type":"scan_done","counts":{},"files":3,"stopped":true}""");
        double end = Secs();
        Check("... also when it is stopped during a pause", end < on + 0.6, on + " then " + end);
        Ev("""{"type":"scan_start","label":"Threat scan","kind":"threat","total":9}""");
        Pump(300);
        Check("... and the next scan starts at nothing", Secs() < 1.2 && Secs() > 0.1, Secs());
    }

    /// <summary>An engine that ends during a scan that had already found something.</summary>
    static void Crash(ScanView scan)
    {
        S.HandleEvent(Obj("""{"type":"scan_start","label":"Quick scan","kind":"quick","total":10}"""));
        S.HandleEvent(Obj("""{"type":"scan_result","item":{"id":"c1","path":"C:\\x\\a.exe","name":"a.exe","level":"critical","score":90}}"""));
        S.HandleEvent(Obj("""{"type":"scan_progress","done":4,"total":10,"path":""}"""));
        typeof(Store).GetMethod("EngineStopped", Any).Invoke(S, null);
        var said = Text(scan, "_status");
        Check("a scan cut short still says what it had found", said.Contains("did not finish") && said.Contains("1 critical") && !said.Contains("Nothing risky"), said);
    }

    [DllImport("user32.dll")] static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);

    /// <summary>Windows first asks every program whether the session may end. WPF took the question for the end itself, so
    /// after a cancelled shutdown Windows went on without Ellis. Last, because the old window is gone after it.</summary>
    static void SessionEnd(Application app)
    {
        typeof(Application).GetMethod("EnsureHwndSource", Any).Invoke(app, null);
        var parking = typeof(Application).GetField("_parkingHwnd", Any).GetValue(app);
        var h = (IntPtr)parking.GetType().GetProperty("Handle", Any).GetValue(parking);
        int ended = 0;
        typeof(Store).Assembly.GetType("Ellis.Core.SessionEnd")?.GetMethod("Watch", Any)?.Invoke(null, new object[] { (Action)(() => ended++) });
        bool Closing() => (bool)typeof(Application).GetProperty("IsShuttingDown", Any).GetValue(null);
        const uint Query = 0x11, End = 0x16;
        Check("Ellis does not stand in the way of a shutdown", SendMessageW(h, Query, IntPtr.Zero, IntPtr.Zero) == (IntPtr)1);
        Check("it stays when Windows only asks", !Closing() && ended == 0);
        SendMessageW(h, End, IntPtr.Zero, IntPtr.Zero);
        Pump(200);
        Check("... and when the shutdown is cancelled", !Closing() && ended == 0);
        SendMessageW(h, Query, IntPtr.Zero, IntPtr.Zero);
        SendMessageW(h, End, (IntPtr)1, IntPtr.Zero);
        SendMessageW(h, End, (IntPtr)1, IntPtr.Zero);
        Check("it closes, once, when the session really ends", ended == 1, ended);
    }
}
