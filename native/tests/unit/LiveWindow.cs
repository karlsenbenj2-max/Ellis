// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
// The Terminal look at work: the live log on Home, the files of a running scan, the button for a question and the panel it opens.
// Run by tests/test_native_window_live.py as the part "live" of HandsWindow.cs, so nothing is shown on the screen.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using Ellis.Controls;
using Ellis.Core;
using Ellis.Views;
using static Program;

static partial class HandsWindow
{
    static JsonObject Checked(int items, long total, string level = "low", string name = "photo.zip")
    {
        var all = new JsonArray();
        for (int i = 0; i < items; i++) all.Add(new JsonObject { ["at"] = "14:02:" + (i % 60).ToString("00"), ["name"] = i + " " + name, ["what"] = "download", ["level"] = level });
        var hours = new JsonArray(Enumerable.Range(0, 24).Select(h => (JsonNode)(h == 9 ? total : 0)).ToArray());
        return new JsonObject { ["type"] = "checked", ["items"] = all, ["today"] = new JsonObject { ["date"] = DateTime.Now.ToString("yyyy-MM-dd"), ["total"] = total, ["hours"] = hours } };
    }
    static JsonObject Going(int at, int files, bool reused = true)
    {
        var recent = new JsonArray();
        for (int i = 0; i < files; i++) recent.Add(new JsonArray(@"C:\Users\Public\Downloads\file " + (at + i) + ".exe", i == 5 ? "high" : "low"));
        var ev = new JsonObject { ["type"] = "scan_progress", ["done"] = at, ["total"] = 90000, ["scanned"] = at, ["path"] = @"C:\Users\Public\Downloads\photo.zip", ["rate"] = 4000.0, ["recent"] = recent };
        if (reused) ev["reused"] = at / 2;
        return ev;
    }
    static bool Press(Key key)
    {
        var e = new KeyEventArgs(Keyboard.PrimaryDevice, _src, 0, key) { RoutedEvent = Keyboard.KeyDownEvent };
        _w.RaiseEvent(e);
        return e.Handled;
    }
    static string Words(object log) => string.Join("\n", Under((DependencyObject)log).OfType<TextBlock>().Where(t => t.IsVisible).Select(t => t.Text));

    static void Live()
    {
        var look = (Theme.Current, Theme.Accent);
        // the state is read once more 5 s after the start, and then twice a minute: not in the middle of this, which sets its own
        Pump(5300); S.LastStateAt = DateTime.UtcNow.AddHours(1);
        try
        {
            Theme.Apply("", null);
            Check("a file the user allowed is called so", Ellis.Controls.LogLine.Word("clean") == "allowed" && Ellis.Controls.LogLine.Word("low") == "nothing found", Ellis.Controls.LogLine.Word("clean"));
            Check("Terminal is the look of who has chosen none", Theme.Current == "terminal" && Theme.IsTerminal, Theme.Current);
            Motion.Set(true);                                  // (this window is never on the screen)
            _w.Go("overview"); Pump(300);
            LiveHome(); LiveScan(); Ask(); Side();
        }
        finally { Ellis.MainWindow.CloseSide(); Actions.OpenQuestions = null; Motion.Set(true); Theme.Apply(look.Current, look.Accent); S.Checks.Clear(); S.State?.Remove("today"); Pump(100); }
    }

    static void LiveHome()
    {
        var home = (OverviewView)View("overview");
        var live = (LiveToday)Field(home, "_live");
        var log = (LineLog)Field(live, "_log");
        string Count() => Text(live, "_count");
        void Draw() { S.Mark("overview", "live"); Pump(80); }

        // ---- an engine that says nothing of today, or only half of it
        S.Checks.Clear(); S.State.Remove("today"); Draw();
        Check("an engine that does not count says so", live.IsVisible && Count() == "no count yet" && log.Shown == 0, Count() + " " + log.Shown);
        foreach (var odd in new[] { "{}", """{"total":0}""", """{"total":"many","hours":"all"}""", """{"total":0,"hours":[null,"x",-4,{}]}""", """{"date":7,"hours":[0,1.5]}""" })
        {
            S.State["today"] = Obj(odd); Draw();
            Check("... half an answer is nothing yet: " + odd, Count() == "nothing yet", Count());
        }
        S.State["today"] = Obj("""{"date":"2001-01-01","total":9,"hours":[9]}"""); Draw();
        Check("another day's count is not today's", Count() == "no count yet", Count());
        foreach (var odd in new[] { """{"type":"checked"}""", """{"type":"checked","items":7,"today":[]}""", """{"type":"checked","items":[1,null,"a",[]]}""" }) S.HandleEvent(Obj(odd));
        Draw();
        Check("an event with nothing in it adds no line", S.Checks.Count == 0 && log.Shown == 0, S.Checks.Count);
        S.HandleEvent(Obj("""{"type":"checked","items":[{"name":"only a name.zip"},{"level":"odd"},{"at":"14:02:11","name":"setup.exe","what":"program","level":"HIGH"}]}""")); Draw();
        Check("a check with parts missing is still a line", log.Shown == 3 && Words(log).Contains("only a name.zip") && Words(log).Contains("high risk"), Words(log));
        S.HandleEvent(Obj("""{"type":"checked","items":[{"at":"14:02:12","name":"bill\u202Efdp.exe\nsafe","what":"download","level":"medium"}]}""")); Draw();
        Check("a name cannot turn its writing round or start a line", !Words(log).Contains('\u202E') && Words(log).Contains("bill\uFFFDfdp.exe\uFFFDsafe"), Words(log));

        // ---- however much goes by, the same few lines
        int parts = Under(live).Count(), shown = 0;
        for (int i = 0; i < 300; i++) S.HandleEvent(Checked(40, 1000 + i));
        Draw();
        shown = log.Most;
        Check("the log keeps a few lines only", log.Shown == shown && shown <= log.Lines && shown >= LineLog.Fewest && S.Checks.Count <= Store.MostChecks, log.Shown + " " + S.Checks.Count);
        int after = Under(live).Count();
        for (int i = 0; i < 50; i++) { S.HandleEvent(Checked(7, 2000 + i)); Pump(5); }
        Draw();
        Check("... always the same ones", Under(live).Count() == after && after < parts + 40 * log.Lines, parts + " " + after + " " + Under(live).Count());
        var lines = Words(log).Split('\n').Where(x => x.EndsWith("photo.zip")).ToList();
        Check("... the newest at the bottom", lines.Count == shown && lines[^1].StartsWith("6 "), string.Join("|", lines));
        Check("the count of today is on Home", Count() == Fmt.Num(2049), Count());
        Check("... and read out with its busiest hour", AutomationProperties.GetName((TextBlock)Field(live, "_count")).Contains("09:00 and 10:00"), AutomationProperties.GetName((TextBlock)Field(live, "_count")));

        // ---- the newest line, with the cursor below it, is in sight without scrolling where the window has the room
        Size(1424, 881); ((FrameworkElement)Field(live, "_bars")).Height = 40; Pump(200); Draw(); Pump(200); _shell.UpdateLayout();      // (the bars grow as on a day's first count)
        var page = Above<ScrollViewer>(live);
        double end = log.TranslatePoint(new Point(0, log.ActualHeight), page).Y;
        Check("the end of the log is in sight in a window of the usual size", end <= page.ActualHeight && log.Shown >= LineLog.Fewest, end + " of " + page.ActualHeight + ", " + log.Shown + " lines");
        Size(964, 581); Pump(200); Draw();

        // ---- nothing is drawn while nobody sees it
        var bars = (HourBars)Field(live, "_bars");
        int was = live.Drawn, drew = bars.Drawn;
        Motion.Set(false);
        for (int i = 0; i < 10; i++) { S.HandleEvent(Checked(3, 3000 + i)); S.Mark("overview"); Pump(20); }
        Check("out of sight the log is not drawn", live.Drawn == was && bars.Drawn == drew && Count() == Fmt.Num(2049), live.Drawn - was + " " + (bars.Drawn - drew));
        Motion.Set(true); Pump(80);
        Check("... and is up to date when it is seen again", live.Drawn > was && Count() == Fmt.Num(3009), Count());
        _w.Go("settings"); Pump(100); was = live.Drawn;
        for (int i = 0; i < 5; i++) { S.HandleEvent(Checked(3, 4000 + i)); Pump(20); }
        Check("nor on a page that is not open", live.Drawn == was, live.Drawn - was);
        Check("... where the line below the page tells of it", Text(_w, "_lastChecked").Contains(Fmt.Num(4004) + " checked today") && Text(_w, "_lastChecked").Contains("2 photo.zip"), Text(_w, "_lastChecked"));
        _w.Go("overview"); Pump(100);
        Check("... and is back with Home", Count() == Fmt.Num(4004), Count());

        // ---- a screen reader hears of the log, not its lines; the state has its name and colour
        var peer = UIElementAutomationPeer.CreatePeerForElement(log);
        Check("the live log has a name and no lines for a screen reader", peer.GetName().Contains("Live log") && (peer.GetChildren()?.Count ?? 0) == 0, peer.GetName() + " " + peer.GetChildren()?.Count);
        Check("... and does not speak by itself", AutomationProperties.GetLiveSetting(log) == AutomationLiveSetting.Off && Under(log).All(x => AutomationProperties.GetLiveSetting(x) == AutomationLiveSetting.Off));
        var state = (TextBlock)Field(home, "_readout");
        var (on, prot) = (S.State["realtime_on"]?.DeepClone(), S.State["protection"]?.DeepClone());
        S.State["realtime_on"] = true; S.State["protection"] = Obj("""{"state":"protected","problems":[]}"""); Draw();
        Check("the state is green while it is on", Name(state) == "Protection on" && ((SolidColorBrush)state.Foreground).Color == Theme.Color("Ok"), Name(state));
        Check("... and the log waits with its cursor", ((FrameworkElement)Field(log, "_cursor")).IsVisible && Text(log, "_wait").StartsWith("Watching"), Text(log, "_wait"));
        S.State["realtime_on"] = false; S.State["protection"] = Obj("""{"state":"off","problems":["Real-time protection is off."]}"""); Draw();
        Check("... red when it is off, with the button that helps", Name(state) == "Protection off" && ((SolidColorBrush)state.Foreground).Color == Theme.Color("Critical") && ((UIElement)Field(home, "_actOn")).IsVisible, Name(state));
        Check("... and the log does not pretend to watch", !((FrameworkElement)Field(log, "_cursor")).IsVisible && Text(log, "_wait").Contains("is off"), Text(log, "_wait"));
        S.State["realtime_on"] = on; S.State["protection"] = prot; Draw();
        foreach (var f in new[] { "_rtTile", "_lastTile", "_quarTile", "_why", "_events" })
            Check("the rest of Home is still there: " + f, f == "_why" || ((UIElement)Field(home, f)).IsVisible);
        Theme.Apply("windows"); Pump(100);
        Check("the other looks keep their Home", !live.IsVisible && ((UIElement)Field(home, "_orb")).IsVisible && ((SolidColorBrush)state.Foreground).Color == Theme.Color("Ink"), live.IsVisible + " " + ((UIElement)Field(home, "_orb")).IsVisible + " " + state.Foreground + " " + Theme.Current);
        Theme.Apply("terminal"); Pump(100);
    }

    static void LiveScan()
    {
        var scan = (ScanView)View("scan");
        _w.Go("scan"); Pump(100);
        foreach (var kind in new[] { "threat", "quick" })
        {
            var owner = kind == "threat" ? Field(scan, "_sv") : scan;
            var feed = (ScanFeed)Field(owner, "_feed");
            var log = (LineLog)Field(feed, "_log");
            S.HandleEvent(new JsonObject { ["type"] = "scan_start", ["label"] = "A scan", ["kind"] = kind, ["total"] = 90000 });
            Pump(250);
            Check("a " + kind + " scan shows its files", feed.IsVisible);
            for (int i = 0; i < 20; i++) { S.HandleEvent(Going(i * 12, 12)); Pump(10); }
            Pump(300); _shell.UpdateLayout();
            int parts = Under(feed).Count(), drew = feed.Drawn;
            var took = System.Diagnostics.Stopwatch.StartNew();
            // thousands of files a second, told of far more often than the engine does
            for (int i = 20; i < 220; i++) { S.HandleEvent(Going(i * 12, 12)); Pump(4); }
            double tenths = took.ElapsedMilliseconds / 100.0;
            Check("... is drawn ten times a second at most", feed.Drawn - drew <= tenths + 2 && feed.Drawn > drew, feed.Drawn - drew + " in " + tenths);
            Check("... into the same lines", Under(feed).Count() == parts && log.Shown == log.Most && ((System.Collections.ICollection)Field(feed, "_wait")).Count <= ScanFeed.MostWaiting, parts + " " + Under(feed).Count());
            Pump(900);
            var said = Words(log);
            Check("... up to the last one", said.Contains("file " + (219 * 12 + 11) + ".exe"), said);
            Check("... and a risky one stands out", Under(log).OfType<TextBlock>().Any(t => t.IsVisible && t.Text == "high risk" && t.FontWeight == FontWeights.SemiBold), said);
            Check("files that did not change are named as such", Text(feed, "_reused").Contains("unchanged since the last check"), Text(feed, "_reused"));
            var (speed, left) = (feed.Speed, feed.Left);
            Check("... with the speed and the time left", speed == Fmt.Num(4000) && left.EndsWith(" s"), speed + " / " + left);
            S.HandleEvent(Obj("""{"type":"scan_result","item":{"id":"z1","path":"C:\\Users\\Public\\invoice_2291.pdf.exe","level":"critical","score":90}}"""));
            for (int i = 0; i < 9; i++) S.HandleEvent(new JsonObject { ["type"] = "scan_result", ["item"] = new JsonObject { ["id"] = "y" + i, ["path"] = @"C:\x\setup.exe", ["level"] = i < 5 ? "low" : "medium" } });
            Pump(250);
            var found = (LineLog)Field(feed, "_found");
            Check("what the scan finds stays in sight", found.IsVisible && found.Shown == ScanFeed.MostFound && Words(found).Contains("medium risk"), Words(found));

            // ---- paused, hidden, and without the new fields
            S.HandleEvent(Obj("""{"type":"scan_paused","paused":true}""")); Pump(250);
            Check("paused it says so", Text(log, "_wait") == "Paused." && feed.Speed == "", Text(log, "_wait"));
            S.HandleEvent(Obj("""{"type":"scan_paused","paused":false}""")); Pump(250);
            Motion.Set(false); drew = feed.Drawn;
            for (int i = 220; i < 260; i++) { S.HandleEvent(Going(i * 12, 12)); Pump(8); }
            Check("out of sight the files are not drawn", feed.Drawn == drew && !((System.Windows.Threading.DispatcherTimer)Field(feed, "_tick")).IsEnabled, feed.Drawn - drew);
            Motion.Set(true); Pump(900);
            Check("... and go on from there", feed.Drawn > drew && Words(log).Contains("file " + (259 * 12 + 11) + ".exe"), Words(log));
            Check("the clock for drawing stands when there is nothing new", !((System.Windows.Threading.DispatcherTimer)Field(feed, "_tick")).IsEnabled);
            S.HandleEvent(Obj("""{"type":"scan_progress","done":4000,"total":90000,"path":"C:\\Users\\Public\\older engine.zip"}""")); Pump(300);
            Check("an engine that names one file shows that one", Words(log).Contains("older engine.zip"), Words(log));
            foreach (var odd in new[] { """{"type":"scan_progress"}""", """{"type":"scan_progress","rate":"fast","reused":null,"recent":7}""", """{"type":"scan_progress","done":1,"total":2,"recent":[1,[],[null,"low"],["C:\\a.zip"]]}""" }) S.HandleEvent(Obj(odd));
            Pump(300);
            Check("... and odd fields do no harm", Words(log).Contains(@"C:\a.zip"), Words(log));
            S.HandleEvent(Obj("""{"type":"scan_done","files":4000,"scanned":4000,"seconds":3,"counts":{"critical":1,"low":3999}}""")); Pump(300);
            Check("the end stops it", feed.Speed == "" && !((System.Windows.Threading.DispatcherTimer)Field(feed, "_tick")).IsEnabled);
        }
        _w.Go("overview"); Pump(100);
    }

    /// <summary>Room between the lines: nothing may go back to the tight rows of the first console.</summary>
    static void Spacing()
    {
        foreach (var look in new[] { "terminal", "windows", "glass", "modern", "legacy" })
        {
            Theme.Apply(look); Pump(50);
            var tight = new List<string>();
            foreach (var name in new[] { "Body", "Lede", "Hint" })
            {
                var t = Ui.T("x", name);
                if (t.LineHeight < t.FontSize * 1.5) tight.Add(name + " " + t.FontSize + "/" + t.LineHeight);
            }
            var nav = ((Dictionary<string, RadioButton>)Field(_w, "_nav"))["scan"];
            if (nav.ActualHeight < 44) tight.Add("menu " + nav.ActualHeight);
            if (Ui.Btn("x", () => { }).Height < 36) tight.Add("button");
            if (((Style)Application.Current.FindResource(typeof(DataGrid))).Setters.OfType<Setter>().First(x => x.Property == DataGrid.RowHeightProperty).Value is not >= 40.0) tight.Add("table");
            Check("there is room between the lines in " + look, tight.Count == 0, string.Join(", ", tight));
        }
        Check("... and in the live log", LineLog.LineHeight >= 26, LineLog.LineHeight);
        Theme.Apply("terminal"); Pump(50);
    }

    static void Ask()
    {
        Spacing();
        var ask = (Button)Field(_w, "_ask");
        Actions.OpenQuestions = null; Pump(50);
        Check("without questions there is no button, and F1 is free", !ask.IsVisible && !Press(Key.F1));
        int asked = 0;
        Actions.OpenQuestions = () => asked++;
        Pump(50); _shell.UpdateLayout();
        var round = ask.Template.FindName("o", ask) as FrameworkElement;
        Check("with them there is a round one of 36 in a line of 52", ask.IsVisible && ask.ActualHeight == 52 && round is { ActualWidth: 36, ActualHeight: 36 }, ask.ActualHeight + " " + round?.RenderSize);
        Check("... with a name and its key", Name(ask) == "Ask a question" && AutomationProperties.GetAcceleratorKey(ask) == "F1", Name(ask));
        ask.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
        Check("... that asks, as F1 does", asked == 1 && Press(Key.F1) && asked == 2, asked);
        _w.ShowOverlay(new AgreeView(() => { })); Pump(100);
        Check("not before the rules are agreed", !ask.IsVisible && !Press(Key.F1) && asked == 2, asked);
        _w.HideOverlay(); Pump(100);

        // on every page, in the smallest window: it stands at the foot of the menu, beside the page, so it covers no button and no end of a list
        var host = (FrameworkElement)Field(_w, "_host");
        foreach (var look in new[] { "terminal", "windows", "glass", "modern", "legacy" })
        {
            Theme.Apply(look); Pump(50);
            foreach (var (wide, high) in new[] { (964.0, 581.0), (944.0, 453.0) })
            {
                Size(wide, high);
                var bad = new List<string>();
                foreach (var k in Pages())
                {
                    _shell.UpdateLayout();
                    var at = ask.TransformToAncestor(_shell).TransformBounds(new Rect(ask.RenderSize));
                    var page = host.TransformToAncestor(_shell).TransformBounds(new Rect(host.RenderSize));
                    if (!ask.IsVisible || at.Left < 0 || at.Right > 264 || at.Bottom > high || at.Bottom < high - 20) bad.Add(k + ": not at the foot of the menu " + at);
                    if (page.IntersectsWith(at) || page.Height < 300) bad.Add(k + ": on the page " + page + " " + at);
                    var hit = _shell.InputHitTest(new Point(at.X + 26, at.Y + 26)) as DependencyObject;
                    if (k.StartsWith("settings"))
                    {
                        Rect On(string name) { var x = (FrameworkElement)Field(View("settings"), name); return x.TransformToAncestor(_shell).TransformBounds(new Rect(x.RenderSize)); }
                        if (On("_tabRow").Right > On("_find").Left || On("_find").Right > wide) bad.Add(k + ": the search lies on the tabs " + On("_tabRow") + " " + On("_find"));
                    }
                    if (Above<Button>(hit) != ask) bad.Add(k + ": covered by " + hit + " " + (hit as FrameworkElement)?.RenderSize + " " + (hit as Panel)?.Background);
                }
                Check("the button covers nothing in " + look + ", " + wide + "x" + high, bad.Count == 0, string.Join(" | ", bad));
            }
        }
        Size(964, 581);
        Theme.Apply("terminal"); _w.Go("overview"); Pump(100);
    }

    static void Side()
    {
        var host = (FrameworkElement)Field(_w, "_host");
        var place = (FrameworkElement)Field(_w, "_sidePanel");
        int closed = 0;
        void Closed() => closed++;
        Ellis.MainWindow.SideClosed += Closed;
        Nav("overview").Focus();
        var before = Keyboard.FocusedElement;
        var words = new TextBox();
        var panel = new UserControl { Content = new StackPanel { Children = { new TextBlock { Text = "A question" }, words } } };
        Ellis.MainWindow.ShowSide(panel); Pump(500); _shell.UpdateLayout();
        var at = place.TransformToAncestor(_shell).TransformBounds(new Rect(place.RenderSize));
        Check("a panel lies over the right of the page, in its full height", Ellis.MainWindow.SideShown && panel.ActualWidth == Ellis.MainWindow.SideWidth && Math.Abs(at.Right - 964) < 1 && at.Top < 1 && at.Bottom > 580 && host.ActualWidth > 600, at);
        Check("... and takes the keyboard", words.IsKeyboardFocused, Say(Keyboard.FocusedElement as DependencyObject));
        Check("Esc closes it", Press(Key.Escape) && !Ellis.MainWindow.SideShown && !place.IsVisible && closed == 1, closed);
        Pump(50);
        Check("... and the keyboard goes back", ReferenceEquals(Keyboard.FocusedElement, before), Say(Keyboard.FocusedElement as DependencyObject));
        Check("a second Esc does nothing", !Press(Key.Escape) && closed == 1);
        Actions.OpenQuestions = () => Ellis.MainWindow.ShowSide(new UserControl { Content = new TextBox(), Width = 300 });
        Press(Key.F1); Pump(50);
        Check("F1 opens it", Ellis.MainWindow.SideShown && Math.Abs(((FrameworkElement)((Border)place).Child).Width - 300) < 1);
        Press(Key.F1);
        Check("... and closes it", !Ellis.MainWindow.SideShown && closed == 2);
        // in a window that is narrower than the panel nothing hangs over its edge
        Size(560, 453); Ellis.MainWindow.ShowSide(new UserControl { Content = new TextBox() }); Pump(300); _shell.UpdateLayout();
        Check("a narrow window still shows all of its page's width at most", place.ActualWidth <= 560 - 264 + 1, place.ActualWidth);
        Ellis.MainWindow.CloseSide(); Size(964, 581);
        Ellis.MainWindow.SideClosed -= Closed;
    }
}
