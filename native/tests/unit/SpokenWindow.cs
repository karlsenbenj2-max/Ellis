// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
// What a screen reader gets to hear, and the confirm sheet on a small screen. Run in a process of its own by
// tests/test_last_native_window.py:  dotnet UnitTests.dll <python.exe> <more_engine.py> <scratch folder> spoken
// No window is shown: the pages are put into an invisible one, and the listener is a real UI Automation client.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using Ellis.Core;
using Ellis.Engine;
using Ellis.Views;
using static Program;

static class SpokenWindow
{
    static Store S => Store.I;
    static readonly List<string> Heard = new();
    static MethodInfo Method(object o, string name) => o.GetType().GetMethod(name, Any);

    static bool Hears(string text, int seconds = 5)
    {
        for (int i = 0; i < seconds * 20; i++)
        {
            lock (Heard) if (Heard.Any(h => h.Contains(text))) return true;
            Pump(50);
        }
        return false;
    }
    static string All() { lock (Heard) return Heard.Count == 0 ? "nothing" : string.Join(" | ", Heard); }

    public static void Run()
    {
        Rows();
        Sheets();
        Spoken();
    }

    static void Rows()
    {
        var name = typeof(ScanView).Assembly.GetType("Ellis.Views.ScHelp").GetMethod("RowName", Any);
        string Row(string json) => (string)name.Invoke(null, new object[] { Obj(json) });
        void Reads(string what, string json, string want) { var got = Row(json); Check(what, got == want, got); }
        Reads("a file that could not be scanned is not read out as low risk",
            """{"name":"report.docx","level":"low","verdict":"Could not fully scan","error":"the file is open in another program"}""", "report.docx, Could not fully scan");
        Reads("... nor one that is only partly checked", """{"name":"big.zip","level":"low","verdict":"Could not fully scan","error":"","incomplete":true}""", "big.zip, Could not fully scan");
        Reads("... nor one that is only online", """{"name":"a.pdf","level":"low","verdict":"Not checked: only online","incomplete":true}""", "a.pdf, Not checked: only online");
        Reads("a risk that was found stays the first thing to say", """{"name":"b.zip","level":"high","verdict":"High risk","incomplete":true,"quarantined":true}""", "b.zip, High, quarantined");
        Reads("a checked file is read out as before", """{"name":"c.exe","level":"low","verdict":"No threats found","error":"","incomplete":false}""", "c.exe, Low");
        Reads("an item with lost details is unknown", """{"name":"Damaged item 7","level":"unknown","damaged":true}""", "Damaged item 7, Unknown");
        Reads("... and an event without a level is not", """{"title":"USB drive checked"}""", "USB drive checked, Info");
        var shown = ((Panel)Ui.Risk("unknown")).Children.OfType<TextBlock>().Single().Text;
        Check("the lists show the same word", shown == "Unknown", shown);
    }

    /// <summary>1920x1080 at 200% leaves 492 units of height: a sheet must keep its buttons inside that.</summary>
    static void Sheets()
    {
        var work = typeof(SystemParameters).GetField("_workArea", BindingFlags.NonPublic | BindingFlags.Static);
        var real = SystemParameters.WorkArea;
        if (work == null) { Check("the work area can be set for the test", false); return; }
        try
        {
            foreach (var (name, high, rows, title) in new[] {
                ("200%", 492.0, 60, "Change 60 settings?"), ("200%, a long title", 492.0, 60, string.Join(" ", Enumerable.Repeat("Restore this file?", 12))),
                ("a normal screen", 1040.0, 60, "Change 60 settings?"), ("200%, a short text", 492.0, 2, "Sure?") })
            {
                work.SetValue(null, new Rect(0, 0, 960, high));
                var w = new SheetWindow(title, Enumerable.Range(1, rows).Select(i => (object)("Row " + i)), "Go on", false, true);
                var page = (FrameworkElement)w.Content;
                w.Content = null;
                page.Measure(new Size(w.Width, double.PositiveInfinity));
                page.Arrange(new Rect(page.DesiredSize));
                page.UpdateLayout();
                var all = new List<DependencyObject>();
                void Walk(DependencyObject d) { for (int i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++) { var c = VisualTreeHelper.GetChild(d, i); all.Add(c); Walk(c); } }
                Walk(page);
                var scroll = all.OfType<ScrollViewer>().First();
                var buttons = all.OfType<Button>().ToList();
                double end = buttons.Max(b => b.TranslatePoint(new Point(0, b.ActualHeight), page).Y);
                Check("the sheet's buttons are on the screen at " + name, buttons.Count == 2 && buttons.All(b => b.ActualHeight > 20) && end <= high && page.DesiredSize.Height <= high, end + " of " + page.DesiredSize.Height);
                Check("... with the text above them", scroll.ActualHeight > 30 && scroll.TranslatePoint(new Point(0, scroll.ActualHeight), page).Y < end - 20, scroll.ActualHeight);
                if (rows > 2) Check("... that scrolls", scroll.ScrollableHeight > 0, scroll.ScrollableHeight);
                else Check("... in full, and the sheet is only as tall as it needs", scroll.ScrollableHeight == 0 && page.DesiredSize.Height < 250, page.DesiredSize.Height);
                if (high > 1000) Check("... and it keeps its usual size there", scroll.ActualHeight == 420, scroll.ActualHeight);
            }
        }
        finally { work.SetValue(null, real); }
    }

    static void Spoken()
    {
        var main = new Ellis.MainWindow(true);
        var notices = (StackPanel)Field(main, "_notices");
        ((Panel)VisualTreeHelper.GetParent(notices) ?? (Panel)notices.Parent).Children.Remove(notices);
        var page = new ContentControl();
        var root = new StackPanel { Children = { notices, page } };
        using var src = new HwndSource(new HwndSourceParameters("Ellis unit test") { WindowStyle = unchecked((int)0x80000000), Width = 900, Height = 700 }) { RootVisual = root };
        AutomationEventHandler on = (o, _) => { try { lock (Heard) Heard.Add(((AutomationElement)o).Current.Name); } catch { } };
        // a client may not listen from the thread of the window it listens to
        var listen = Task.Run(() => Automation.AddAutomationEventHandler(AutomationElementIdentifiers.LiveRegionChangedEvent, AutomationElement.FromHandle(src.Handle), TreeScope.Subtree, on));
        for (int i = 0; i < 400 && !(listen.IsCompleted && AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged)); i++) Pump(50);
        Check("the test can listen like a screen reader", listen.IsCompletedSuccessfully && AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged), listen.Exception);

        AutomationLiveSetting Tone(string level) =>
            AutomationProperties.GetLiveSetting(((DockPanel)((Border)main.Notice(level, "tone " + level, true).Child).Child).Children.OfType<TextBlock>().First(t => t.Text.Contains("tone")));
        main.Notice("high", "Could not quarantine x.exe", false);
        Check("a notice is read out", Hears("Could not quarantine x.exe"), All());
        main.Notice("info", "Nothing was checked", false);
        Check("... also one that goes by itself", Hears("Nothing was checked"), All());
        Check("a warning interrupts, other notices wait", Tone("critical") == AutomationLiveSetting.Assertive && Tone("high") == AutomationLiveSetting.Assertive && Tone("info") == AutomationLiveSetting.Polite);

        var agree = new AgreeView(() => { });
        page.Content = agree;
        Pump(200);
        for (int i = 0; i < 2; i++)                          // a second try that fails is told as well
        {
            lock (Heard) Heard.Clear();
            Method(agree, "Say").Invoke(agree, new object[] { "Could not save your answer" });
            Check("the agreement page tells its error, time " + (i + 1), Hears("Could not save your answer"), All());
        }

        var sv = new ScanAnimation(_ => Task.FromResult<JsonNode>(new JsonObject { ["ok"] = true }));
        page.Content = sv;
        sv.OnEvent(Obj("""{"type":"scan_start","label":"Threat scan","kind":"threat","total":9}"""));
        Check("the start of a threat scan is read out", Hears("Threat scan in progress"), All());
        for (int last = -1; last != Heard.Count;) { last = Heard.Count; Pump(300); }     // it may still come a second time
        lock (Heard) Heard.Clear();
        for (int i = 1; i < 6; i++) sv.OnEvent(Obj("""{"type":"scan_progress","done":3,"total":9,"path":"C:\\x\\a.exe"}"""));
        sv.OnEvent(Obj("""{"type":"scan_done","counts":{},"files":9,"seconds":3}"""));
        Check("... and its end", Hears("Threat scan complete"), All());
        // (this listener gets each event twice, also one raised once by hand, and on a busy PC the start's second one may
        // come only now; five steps would make ten more)
        lock (Heard) Check("... but not every step between them", Heard.Count <= 4 && Heard.All(h => h == "Threat scan complete"), All());

        var scan = new ScanView();
        page.Content = scan;
        Pump(200);
        S.HandleEvent(Obj("""{"type":"scan_start","label":"Quick scan","kind":"quick","total":2}"""));
        S.HandleEvent(Obj("""{"type":"scan_done","kind":"quick","counts":{},"files":2,"seconds":1}"""));
        Check("the end of another scan is read out", Hears("Quick scan finished"), All());

        var check = new CheckView();
        page.Content = check;
        Pump(200);
        Method(check, "OnEnd").Invoke(check, new object[] { false });
        Check("... and that of a system check", Hears("The check did not finish"), All());

        var settings = new SettingsView();
        page.Content = settings;
        Pump(300);
        void Gate(string mode, bool rt) { S.Gate = Obj($$"""{"ok":true,"mode":"{{mode}}","realtime_on":{{(rt ? "true" : "false")}},"programs_watch":true}"""); Method(settings, "DrawGate").Invoke(settings, null); }
        Gate("off", true);
        Pump(300);
        lock (Heard) Heard.Clear();
        Gate("block", false);
        Pump(600);
        Check("a line on a tab that is not open is not read out", !Heard.Any(h => h.Contains("Gatekeeper is not running")), All());
        ((Dictionary<string, RadioButton>)Field(settings, "_tabs"))["protection"].IsChecked = true;
        Gate("off", true);
        Pump(300);
        lock (Heard) Heard.Clear();
        Gate("block", false);
        Check("the Gatekeeper line is read out", Hears("Gatekeeper is not running"), All());
        lock (Heard) Heard.Clear();
        Gate("block", false);
        Pump(600);
        Check("... once", !Heard.Any(h => h.Contains("Gatekeeper is not running")), All());
        page.Content = null;                                 // another page is open
        Pump(200);
        Gate("block", true);
        Pump(600);
        Check("... and not while another page is open", !Heard.Any(h => h.Contains("pauses risky programs")), All());

        // the search on top of the settings, the answer about a link, and the line at the foot of the menu
        page.Content = settings;
        Pump(200);
        lock (Heard) Heard.Clear();
        ((TextBox)Field(settings, "_find")).Text = "qqqq";
        Check("a search in the settings without a result is read out", Hears("No setting has"), All());
        var tools = new ToolsView();
        page.Content = tools;
        Pump(200);
        lock (Heard) Heard.Clear();
        Method(tools, "RenderLink").Invoke(tools, new object[] { Obj("""{"ok":true,"level":"high","host":"a.example.invalid","reasons":[[40,"It is on a list"]],"lists":{"urls":true}}""") });
        Check("the answer about a link is read out, with its reasons", Hears("Do not open this link a.example.invalid") && Hears("It is on a list"), All());
        lock (Heard) Heard.Clear();
        Method(tools, "RenderLink").Invoke(tools, new object[] { Obj("""{"ok":false,"error":"That is not a link"}""") });
        Check("... also that it could not be checked", Hears("That is not a link"), All());
        var fill = tools.GetType().GetMethods(Any).First(m => m.Name == "Fill" && m.GetParameters()[0].ParameterType == typeof(TextBlock));
        void Status(string text) { fill.Invoke(null, new[] { Field(tools, "_updStatus"), new[] { (text, true), (" Checked now.", false) } }); Pump(200); }
        Status("Updating 1 of 2.");
        lock (Heard) Heard.Clear();
        Status("All updates installed.");
        Check("... and how the app updates went", Hears("All updates installed."), All());
        page.Content = Pending.ApplyBar();
        Pending.Stage("ui_size", "large");
        Pump(300);
        lock (Heard) Heard.Clear();
        Pending.Stage("trusted_launchers", "Example, Inc.");
        Check("... and that changes wait to be applied", Hears("changes not applied yet"), All());
        Pending.Items.Clear();
        var watch = (TextBlock)Field(main, "_watch");
        page.Content = Unhook(watch);
        S.State ??= new JsonObject();
        void Guard(string view, bool on) { S.View = view; S.State["realtime_on"] = on; Method(main, "RenderSide").Invoke(main, null); }
        Guard("overview", true);
        Pump(300);
        lock (Heard) Heard.Clear();
        Guard("scan", false);
        Check("on other pages than Home the menu tells that protection went off", Hears("Real-time protection off"), All());

        var wv = new WelcomeView(() => { });
        page.Content = Unhook((FrameworkElement)Field(wv, "_dailyMsg"));
        Pump(200);
        Method(wv, "DailyNote").Invoke(wv, null);
        Check("the first-run note about the missing key is read out", Hears("abuse.ch key"), All());

        var off = Task.Run(Automation.RemoveAllEventHandlers);
        for (int i = 0; i < 200 && !off.IsCompleted; i++) Pump(50);
    }

    /// <summary>The line alone: its page of the first-run wizard is not the one in front.</summary>
    static FrameworkElement Unhook(FrameworkElement e) { ((Panel)e.Parent).Children.Remove(e); return e; }
}
