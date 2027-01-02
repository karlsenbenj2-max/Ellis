// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
// The window used with the keyboard alone, in its smallest size, with the longest texts and for a long time. Run in a process
// of its own by tests/test_native_window_hands.py:  dotnet UnitTests.dll <python.exe> <more_engine.py> <scratch folder> hands [parts, with commas]
// No window is shown: everything lies in a window that only receives messages. It cannot be seen and never comes to the front, so
// the keyboard of whoever sits at the PC stays where it is (checked at the end).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using Ellis.Core;
using Ellis.Engine;
using Ellis.Views;
using static Program;

static partial class HandsWindow
{
    static Store S => Store.I;
    static EngineClient _engine;
    static Ellis.MainWindow _w;
    static Border _shell;
    static HwndSource _src;
    static string _part;

    static T Wait<T>(Task<T> t) { for (int i = 0; i < 200 && !t.IsCompleted; i++) Pump(10); return t.IsCompleted ? t.Result : default; }
    static void Answer(string name, string json) => Wait(_engine.Call("test_answer", name, JsonNode.Parse(json)));
    static MethodInfo Method(object o, string name) => o.GetType().GetMethod(name, Any);
    static FrameworkElement View(string k) => (FrameworkElement)Method(_w, "ViewFor").Invoke(_w, new object[] { k });
    static string Name(DependencyObject d) => d is UIElement e ? UIElementAutomationPeer.CreatePeerForElement(e)?.GetName() ?? "" : "";
    static void Info(string s) { if (_part != null) Console.WriteLine("INFO  " + s); }

    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out int pid);
    [DllImport("user32.dll")] static extern bool SetKeyboardState(byte[] keys);           // (only for this thread)
    [DllImport("user32.dll")] static extern short GetKeyState(int key);
    [DllImport("user32.dll")] static extern IntPtr SetFocus(IntPtr h);
    [DllImport("user32.dll")] static extern IntPtr GetFocus();
    static bool InFront() => GetWindowThreadProcessId(GetForegroundWindow(), out int pid) != 0 && pid == Environment.ProcessId;

    public static void Run(EngineClient client, string part)
    {
        _engine = client;
        _part = part;
        bool Do(string p) => part == null || part.Split(',').Contains(p);
        Fill();
        // (the stand-in engine has "modern" saved; with the part "terminal" everything is tried in the usual look)
        if (part != null && part.Split(',').Contains("terminal"))
        {
            var st = (JsonObject)Wait(_engine.Call("get_state")).DeepClone();
            ((JsonObject)st["settings"]).Remove("ui_theme");
            Answer("get_state", st.ToJsonString());
            Theme.Apply(Theme.Usual);
            Ellis.Core.Actions.OpenQuestions = () => { };
        }
        _w = new Ellis.MainWindow(true);
        Host(_w);
        _w.Boot();
        Pump(700);
        Events();
        foreach (var (name, test) in new (string, Action)[] { ("walk", Walk), ("marked", Marked), ("names", Names), ("small", Small), ("keys", Keys), ("sorting", Sorting), ("kept", Kept), ("dialogs", Dialogs), ("room", Room), ("moving", Moving), ("long", Long), ("rough", Rough), ("access", Access), ("live", Live) })
            if (Do(name))
            {
                var took = Stopwatch.StartNew();
                if (GetFocus() != _src.Handle) SetFocus(_src.Handle);
                try { test(); } catch (Exception e) { Check("the part " + name + " ran to its end", false, e); }
                Info(name + " took " + took.ElapsedMilliseconds + " ms");
            }
        Check("the keyboard stayed with whoever sits at the PC", !InFront());
    }

    /// <summary>The window's content with the same surroundings, at the size a window of this many units has inside.</summary>
    static void Host(Ellis.MainWindow w, double wide = 964, double high = 581)
    {
        var root = (FrameworkElement)w.Content;
        w.Content = null;
        _shell = new Border { Child = new System.Windows.Documents.AdornerDecorator { Child = root },       // (as a real window has)
            Width = wide, Height = high, UseLayoutRounding = true };
        TextElement.SetFontFamily(_shell, w.FontFamily);
        TextElement.SetFontSize(_shell, w.FontSize);
        KeyboardNavigation.SetTabNavigation(_shell, KeyboardNavigationMode.Cycle);
        KeyboardNavigation.SetDirectionalNavigation(_shell, KeyboardNavigationMode.Cycle);
        KeyboardNavigation.SetControlTabNavigation(_shell, KeyboardNavigationMode.Cycle);
        // a popup that can't be activated, below the "window" that stands for messages only
        _src = new HwndSource(new HwndSourceParameters("Ellis unit test")
        {
            WindowStyle = unchecked((int)0x80000000), ExtendedWindowStyle = 0x08000000, ParentWindow = new IntPtr(-3), Width = (int)wide, Height = (int)high,
        })
        { RootVisual = _shell, SizeToContent = SizeToContent.Manual };
        Size(wide, high);
        SetFocus(_src.Handle);
    }

    static void Size(double wide, double high)
    {
        _shell.Width = wide; _shell.Height = high;
        _shell.Measure(new Size(wide, high)); _shell.Arrange(new Rect(0, 0, wide, high)); _shell.UpdateLayout();
    }

    // ---------------------------------------------------------------- the keyboard

    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int key);

    /// <summary>Milliseconds left in this run for waiting until nobody holds Shift, Ctrl, Alt or the Windows key.</summary>
    static int _patience = 90_000;

    /// <summary>Whoever sits at the PC may be typing or playing: a Shift held down would turn a Tab round. Waits until no such key is down.</summary>
    static void KeysUp()
    {
        while (_patience > 0 && new[] { 0x10, 0x11, 0x12, 0x5B, 0x5C }.Any(k => GetAsyncKeyState(k) < 0)) { Pump(20); _patience -= 20; }
    }

    static void Send(Key key, bool shift = false)
    {
        KeysUp();
        var keys = new byte[256];
        if (shift) keys[0x10] = keys[0xA0] = 0x80;
        keys[KeyInterop.VirtualKeyFromKey(key)] = 0x80;
        foreach (var down in new[] { true, false })
        {
            var e = new KeyEventArgs(Keyboard.PrimaryDevice, _src, Environment.TickCount, key) { RoutedEvent = down ? Keyboard.PreviewKeyDownEvent : Keyboard.PreviewKeyUpEvent };
            SetKeyboardState(keys);
            InputManager.Current.ProcessInput(e);
            if (GetKeyState(0x10) < 0 != shift || GetKeyState(KeyInterop.VirtualKeyFromKey(key)) >= 0) _upset++;
        }
        SetKeyboardState(new byte[256]);
    }

    /// <summary>How often a key of whoever sits at the PC got in between. (Windows brings a thread's keys up to date with the real ones.)</summary>
    static int _upset;

    /// <summary>What was found while it is not yet known whether a key got in between.</summary>
    static List<(string what, bool ok, object got)> _held;
    static void Check(string what, bool ok, object got = null) { if (_held != null) _held.Add((what, ok, got)); else Program.Check(what, ok, got); }

    /// <summary>Checks made with keys. They are made again, a few times at most, if a key got in between and only then: a fault stays one.</summary>
    static void Undisturbed(Action checks)
    {
        for (int again = 8; ; again--)
        {
            int before = _upset;
            _held = new();
            List<(string what, bool ok, object got)> found;
            try { checks(); } finally { found = _held; _held = null; }
            if (again > 0 && _upset != before && found.Any(x => !x.ok)) { Info("a key got in between, once more"); continue; }
            foreach (var (what, ok, got) in found) Check(what, ok, got);
            return;
        }
    }

    static DependencyObject Focus => Keyboard.FocusedElement as DependencyObject;
    static IEnumerable<DependencyObject> Under(DependencyObject d)
    {
        if (d is not Visual) yield break;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++)
        {
            var c = VisualTreeHelper.GetChild(d, i);
            yield return c;
            foreach (var x in Under(c)) yield return x;
        }
    }
    static T Above<T>(DependencyObject d) where T : DependencyObject
    {
        while (d is not (null or T)) d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        return (T)d;
    }
    /// <summary>What the Tab key should reach: a list counts once.</summary>
    static List<Control> Reachable(DependencyObject page) => Under(page).OfType<Control>().Where(c => (c.Focusable || c is DataGrid) && c.IsVisible && c.IsEnabled && (c is DataGrid || KeyboardNavigation.GetIsTabStop(c))
        && c is ButtonBase or ComboBox or TextBoxBase or PasswordBox or DataGrid { Items.Count: > 0 } && (c is DataGrid || Above<DataGrid>(c) == null)
        && !(c is ButtonBase && c.TemplatedParent is ComboBox)).ToList();
    static DependencyObject Stop(DependencyObject d) => Above<DataGrid>(d) is { } g ? g : d;
    static string Say(DependencyObject d) => d == null ? "nothing" : d.GetType().Name + " \"" + Name(d) + "\"";

    static List<DependencyObject> Tour(bool back, List<string> unseen = null, UIElement from = null, int most = 200, int again = 4)
    {
        int before = _upset;
        if (GetFocus() != _src.Handle) SetFocus(_src.Handle);
        if (from == null) _shell.MoveFocus(new TraversalRequest(back ? FocusNavigationDirection.Last : FocusNavigationDirection.First)); else from.Focus();
        var o = new List<DependencyObject>();
        for (int i = 0; i < most; i++)
        {
            var at = Focus;
            if (at == null || o.Contains(at)) { o.Add(at); break; }
            o.Add(at);
            Send(Key.Tab, back);
            Pump(1);
            if (unseen != null && Focus is FrameworkElement f && f.ActualHeight > 0)
            {
                _shell.UpdateLayout();
                var r = f.TransformToAncestor(_shell).TransformBounds(new Rect(f.RenderSize));
                // (of something taller than the window its beginning or end is enough)
                if (!(r.Bottom > 4 && r.Top < _shell.ActualHeight - 4 && r.Right > 4 && r.Left < _shell.ActualWidth - 4) || f.ActualHeight < 60 && (r.Top < -1 || r.Bottom > _shell.ActualHeight + 1)) unseen.Add(Say(f) + " " + r);
            }
        }
        if (_upset == before || again == 0) return o;
        Info("a key got in between, once more");
        unseen?.Clear();
        return Tour(back, unseen, from, most, again - 1);
    }

    // ---------------------------------------------------------------- what the pages show

    const string LongFile = "Invoice_2026-12-31_final_version_corrected_with_attachments_and_notes_from_the_accounting_department_(copy 3).pdf.exe";
    const string LongPath = @"C:\\Users\\Public\\Documents\\Customers and suppliers\\Correspondence 2026\\Fourth quarter\\Drafts that still have to be checked\\" + LongFile;
    static string Reasons => "[[40,\"Two file endings: it pretends to be a document, which is what programs do that want to be opened by mistake\",true],[12,\"Came from the internet\",false]]";

    static void Fill()
    {
        string Item(string id, string level, string more) => "{\"id\":\"" + id + "\",\"name\":\"" + LongFile + "\",\"path\":\"" + LongPath + "\",\"level\":\"" + level + "\",\"score\":80,\"sha256\":\"" + new string('a', 64) + "\"" + more + "}";
        Answer("quarantine_list", "[" + string.Join(",", Enumerable.Range(0, 30).Select(i => Item("q" + i, i % 2 == 0 ? "critical" : "high",
            ",\"original_path\":\"" + LongPath + "\",\"quarantined_at\":\"2026-12-31T10:00:00\",\"reasons\":[\"It pretends to be a document\"],\"size\":123456"))) + "]");
        string Gate(string id) => "{\"pid\":7,\"at\":\"2026-12-31T10:00:00\",\"since\":\"2026-12-31T10:00:00\",\"name\":\"" + LongFile + "\",\"path\":\"" + LongPath + "\",\"level\":\"high\",\"verdict\":\"High risk\",\"sha256\":\"" + new string(id[0], 64) + "\",\"reasons\":[\"It is new on this PC\"]}";
        Answer("gate_status", "{\"ok\":true,\"mode\":\"block\",\"realtime_on\":true,\"programs_watch\":true,\"held\":[" + Gate("a") + "],\"locked\":[" + Gate("b") + "],\"allowed\":[" + Gate("c") + "]}");
        Answer("harden_items", "[" + string.Join(",", Enumerable.Range(0, 12).Select(i => "{\"key\":\"k" + i + "\",\"label\":\"Stop Office programs from starting other programs, which harmful documents do, number " + i + "\",\"default\":" + (i < 8 ? "true" : "false") + "}")) + "]");
        Answer("harden_status", "{\"ok\":true,\"backup_exists\":true,\"undo_exists\":true}");
    }

    static void Events()
    {
        void Ev(string json) => S.HandleEvent(Obj(json));
        string[] levels = { "critical", "high", "medium", "low" };
        Ev("""{"type":"scan_start","label":"Threat scan","kind":"quick","total":1840}""");
        for (int i = 0; i < 12; i++)
            Ev("{\"type\":\"scan_result\",\"item\":{\"id\":\"t" + i + "\",\"path\":\"" + LongPath + "\",\"name\":\"" + LongFile + "\",\"level\":\"" + levels[i % 3] + "\",\"score\":80,\"verdict\":\"Very likely malware\",\"sha256\":\"" + new string('a', 64) + "\",\"reasons\":" + Reasons + "}}");
        Ev("""{"type":"scan_done","files":1840,"scanned":1840,"counts":{"critical":4,"high":4,"medium":4,"low":1828},"errors":0,"seconds":7}""");
        Ev("{\"type\":\"findings\",\"items\":[" + string.Join(",", Enumerable.Range(0, 12).Select(i => "{\"id\":\"f" + i + "\",\"level\":\"" + levels[i % 4] + "\",\"area\":\"Start-up items\",\"title\":\"A program in the Temp folder starts with Windows and has a long name that says what it does " + i + "\",\"detail\":\"It was added today.\",\"fix\":\"Remove it if you do not know it.\",\"path\":\"" + LongPath + "\",\"page\":\"firewall\"}")) + "]}");
        for (int i = 0; i < 40; i++)
            Ev("{\"type\":\"rt_event\",\"item\":{\"id\":\"e" + i + "\",\"time\":\"2026-12-31T10:00:" + (i % 60).ToString("00") + "\",\"level\":\"" + levels[i % 4] + "\",\"title\":\"New download checked: " + LongFile + "\",\"detail\":\"It was added today.\",\"path\":\"" + LongPath + "\"}}");
        Ev("{\"type\":\"updates\",\"ok\":true,\"items\":[" + string.Join(",", Enumerable.Range(0, 5).Select(i => "{\"name\":\"A program with a rather long name from a company, number " + i + "\",\"id\":\"Company.Program.With.A.Long.Identifier." + i + "\",\"current\":\"2026.12.31.123456\",\"available\":\"2027.01.01.123456\",\"source\":\"winget\"}")) + "]}");
        S.State["last_check"] = JsonNode.Parse("""{"when":"2026-12-31T10:00:00","lowers":[{"level":"high","title":"The firewall is off for public networks","points":15,"fix":"Turn it on in Windows Security.","page":"firewall"}]}""");
        S.State["score"] = 74;
        _ = S.RefreshQuarantine();
        _ = S.RefreshGate();
        S.Mark("overview", "scan", "check", "realtime", "rtlog", "quarantine", "blocked", "harden", "settings", "other", "side", "navn");
        Pump(600);
    }

    // ---------------------------------------------------------------- the tests

    /// <summary>Every page, with each tab of the settings and of the event log for itself.</summary>
    static IEnumerable<string> Pages()
    {
        foreach (var k in ViewKeys.All)
        {
            _w.Go(k);
            if (k is "realtime" or "settings")
            {
                var tabs = k == "settings" ? ((Dictionary<string, RadioButton>)Field(View(k), "_tabs")).Values.ToList()
                    : new List<RadioButton> { (RadioButton)Field(View(k), "_tabProtect"), (RadioButton)Field(View(k), "_tabLog") };
                foreach (var t in tabs) { t.IsChecked = true; Pump(150); _shell.UpdateLayout(); yield return k + ", " + Name(t); }
                tabs[0].IsChecked = true;
                continue;
            }
            Pump(150); _shell.UpdateLayout();
            yield return k;
        }
    }

    static string Few(IEnumerable<string> all) { var l = all.Distinct().ToList(); return l.Count + ": " + string.Join(" | ", l.Take(part == null ? 6 : 60)); }
    static string part => _part;

    /// <summary>Tab and Shift+Tab go through everything once, in the opposite order, and what has the keyboard can be seen.</summary>
    static void Walk()
    {
        foreach (var k in Pages())
        {
            var want = Reachable(_shell);
            var unseen = new List<string>();
            var on = Tour(false, unseen);
            var seenOn = unseen.ToList();
            var back = Tour(true, unseen);
            unseen.AddRange(seenOn);
            var seen = on.Select(Stop).ToHashSet();
            var missed = want.Where(x => !seen.Contains(x)).Select(Say).ToList();
            Check("Tab reaches everything: " + k, missed.Count == 0, Few(missed));
            Check("... and comes round again: " + k, on.Count > 5 && on[^1] == on[0] && back[^1] == back[0], on.Count + " and " + back.Count + " " + Say(on[^1]) + " / " + Say(back[^1]) + " after " + Say(back.Count > 1 ? back[^2] : null));
            int heads = on.Take(on.Count - 1).Count(x => x is DataGridColumnHeader), full = want.OfType<DataGrid>().Count(g => g.Items.Count > 0);
            Check("... its headings are one step too: " + k, heads == full, heads + " steps, " + full + " lists with rows");
            int lists = on.Count(x => x is DataGridCell), grids = want.Count(x => x is DataGrid);
            Check("... a list is one step: " + k, lists == grids, lists + " steps in " + grids + " lists");
            var turned = back.Take(back.Count - 1).Reverse().Select(Stop).ToList();
            // (a round has no beginning: a page may have put the keyboard in its first field just before one of the two)
            int start = on.Count > 0 ? turned.IndexOf(Stop(on[0])) : -1;
            if (start > 0) turned = turned.Skip(start).Concat(turned.Take(start)).ToList();
            Check("... Shift+Tab goes the same way back: " + k, on.Take(on.Count - 1).Select(Stop).SequenceEqual(turned),
                string.Join(" | ", on.Select(x => Say(Stop(x)))) + "\n      // " + string.Join(" | ", turned.Select(Say)));
            Check("... and what has the keyboard is in sight: " + k, unseen.Count == 0, Few(unseen));
        }
        _w.Go("other"); Pump(100);
        var tools = View("other");
        var order = Tour(false).ToList();
        Check("the link's field comes before its button", order.IndexOf((DependencyObject)Field(tools, "_linkIn")) is > 0 and var f && f < order.IndexOf((DependencyObject)Field(tools, "_linkGo")));
    }

    /// <summary>The picture of a control and a little round it, for a comparison.</summary>
    static byte[] Look(FrameworkElement e)
    {
        _shell.UpdateLayout();
        var at = e.TransformToAncestor(_shell).TransformBounds(new Rect(-4, -4, e.RenderSize.Width + 8, e.RenderSize.Height + 8));      // (the frame is drawn round it)
        var b = new System.Windows.Media.Imaging.RenderTargetBitmap((int)_shell.ActualWidth, (int)_shell.ActualHeight, 96, 96, PixelFormats.Pbgra32);
        b.Render(_shell);
        var r = Rect.Intersect(at, new Rect(0, 0, b.PixelWidth, b.PixelHeight));
        if (r.IsEmpty || (int)r.Width < 1 || (int)r.Height < 1) return Array.Empty<byte>();
        var px = new byte[(int)r.Width * (int)r.Height * 4];
        b.CopyPixels(new Int32Rect((int)r.X, (int)r.Y, (int)r.Width, (int)r.Height), px, (int)r.Width * 4, 0);
        return px;
    }

    /// <summary>Whoever has no mouse sees where the keyboard is.</summary>
    static void Marked()
    {
        // WPF draws the frame only after a key was pressed; here every control gets the keyboard without one
        var always = typeof(KeyboardNavigation).GetProperty("AlwaysShowFocusVisual", Any);
        Check("WPF can be asked to show where the keyboard is", always != null);
        always?.SetValue(null, true);
        Keyboard.ClearFocus();
        foreach (var k in Pages())
        {
            var bad = new List<string>();
            foreach (var c in Reachable(_shell).Where(c => c is not (DataGrid or TextBoxBase)))
            {
                c.Focus(); Pump(1);                                       // (comes into sight)
                if (!c.IsKeyboardFocusWithin) { bad.Add("no focus: " + Say(c)); continue; }
                var with = Look(c);
                Keyboard.ClearFocus();
                if (with.Length == 0 || with.SequenceEqual(Look(c))) bad.Add(Say(c));
            }
            Check("the control with the keyboard is marked: " + k, bad.Count == 0, Few(bad));
        }
    }

    /// <summary>A name for everything, cells and texts too, and two buttons with the same word are told apart.</summary>
    static void Names()
    {
        foreach (var k in Pages())
        {
            var mute = Under(_shell).OfType<Control>().Where(c => c.IsVisible && c.Focusable && c is DataGridCell or TextBoxBase && Name(c).Trim() == "").Select(c => c.GetType().Name + " " + (c is DataGridCell d ? d.Column.Header : "")).ToList();
            Check("cells and fields have names: " + k, mute.Count == 0, Few(mute));
            foreach (var g in Under(View(S.View)).OfType<DataGrid>()) g.UnselectAll();       // (its details repeat the buttons of the bar above)
            Pump(100);
            var twice = Reachable(View(S.View)).OfType<ButtonBase>().GroupBy(b => Name(b) + "\n" + UIElementAutomationPeer.CreatePeerForElement(b).GetHelpText()).Where(g => g.Count() > 1).Select(g => g.Key.Replace("\n", " / ") + " x" + g.Count()).ToList();
            Check("... and two buttons are not called the same: " + k, twice.Count == 0, Few(twice));
        }
    }

    /// <summary>The numbers in the menu are heard too, and a notice is seen above the first-run pages.</summary>
    static void Small()
    {
        var q = UIElementAutomationPeer.CreatePeerForElement(Nav("quarantine")).GetHelpText();
        Check("the number in the menu belongs to its line", q == "Items: 30", q);
        _w.ShowOverlay(new WelcomeView(() => { })); Pump(50);
        var note = _w.Notice("info", "Something happened", true); Pump(50);
        var close = Under(note).OfType<Button>().First();
        var hit = _shell.InputHitTest(close.TranslatePoint(new Point(close.ActualWidth / 2, close.ActualHeight / 2), _shell)) as DependencyObject;
        Check("a notice lies above the first-run pages", close.IsVisible && Above<Button>(hit) == close, Say(hit));
        _w.HideOverlay();
        close.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); Pump(300);
    }

    static RadioButton Nav(string k) => ((Dictionary<string, RadioButton>)Field(_w, "_nav"))[k];

    static void Keys()
    {
        foreach (var key in new[] { Key.Space, Key.Enter })
        {
            Undisturbed(() => Opens(key));
            foreach (var k in new[] { "scan", "check", "quarantine", "realtime" }) Undisturbed(() => InAList(key, k));
        }
    }

    static void Opens(Key key)
    {
        _w.Go("overview"); Pump(50);
        Nav("check").Focus(); Send(key); Pump(50);
        Check(key + " opens a page in the menu", S.View == "check", S.View);
        Check("... and the keyboard stays there", Nav("check").IsKeyboardFocused, Say(Focus));
        _w.Go("settings"); Pump(50);
        var tabs = (Dictionary<string, RadioButton>)Field(View("settings"), "_tabs");
        tabs["general"].IsChecked = true; tabs["about"].Focus(); Send(key); Pump(50);
        Check(key + " opens a tab", tabs["about"].IsChecked == true);
        _w.Go("realtime"); Pump(50);
        var log = (RadioButton)Field(View("realtime"), "_tabLog");
        ((RadioButton)Field(View("realtime"), "_tabProtect")).IsChecked = true; log.Focus(); Send(key); Pump(50);
        Check("... also that of the event log: " + key, log.IsChecked == true, Say(Focus) + " " + log.IsVisible + " " + S.View);
        _w.Go("overview"); Pump(50);
        ((Button)Field(View("overview"), "_quarTile")).Focus(); Send(key); Pump(50);
        Check(key + " opens a tile", S.View == "quarantine", S.View);
    }

    static void InAList(Key key, string k)
    {
        _w.Go(k); Pump(200);
        var grid = Under(View(k)).OfType<DataGrid>().First(g => g.IsVisible);
        grid.UnselectAll();
        Keyboard.Focus(Under(grid).OfType<DataGridCell>().First());
        Pump(100);
        Send(Key.Down); Pump(200);
        Check("the arrow goes to the next row: " + k, grid.SelectedIndex == 1 && grid.SelectedItems.Count == 1, grid.SelectedIndex);
        Send(Key.Down); Pump(50);
        var place = Above<DataGridRow>(Focus)?.Item;
        Send(Key.Tab); Pump(50); var next = Focus;
        Send(Key.Tab, true); Pump(50);
        Check("the Tab key leaves the list and Shift+Tab comes back to the same row: " + k, Above<DataGrid>(next) != grid && place != null && Above<DataGridRow>(Focus)?.Item == place,
            Say(next) + ", " + Say(Focus) + $", row {grid.Items.IndexOf(place)} left, now {grid.Items.IndexOf(Above<DataGridRow>(Focus)?.Item)}, selected {grid.SelectedIndex}, {_upset} upset");
        Send(Key.Up); Pump(100);
        if (key == Key.Enter)
        {
            Send(key); Pump(200);
            Check("Enter goes to the details: " + k, Above<DataGrid>(Focus) == null && Focus is FrameworkElement { IsVisible: true } and not Border, Say(Focus));
            Send(Key.Escape); Pump(100);
            Check("... and Escape back to the row: " + k, Above<DataGridRow>(Focus)?.Item == grid.SelectedItem && grid.SelectedItem != null, Say(Focus));
        }
        else
        {
            Send(key); Pump(200);
            Check("Space leaves the list in working order: " + k, Above<DataGrid>(Focus) == grid, Say(Focus));
        }
        Send(Key.Escape); Pump(100);
        Check("Escape ends the selection: " + k, grid.SelectedItems.Count == 0, grid.SelectedItems.Count);
    }

    /// <summary>What a mouse or the eyes get has another way too: sorting leaves the chosen rows chosen, a list tells its keys, a bar
    /// has a name, a level that is only a sign is also said, and a notice can be copied without a mouse.</summary>
    static void Access()
    {
        typeof(KeyboardNavigation).GetProperty("AlwaysShowFocusVisual", Any)?.SetValue(null, true);
        foreach (var k in new[] { "scan", "check", "quarantine", "realtime" }) Undisturbed(() => Chosen(k));

        foreach (var k in new[] { "scan", "check" })
        {
            _w.Go(k); Pump(100);
            var bar = (ProgressBar)Field(View(k), "_bar");
            Check("the progress bar has a name: " + k, Name(bar).Trim() != "", "none");
        }

        _w.Go("overview"); Pump(150); _shell.UpdateLayout();
        var levels = new[] { "Critical. ", "High. ", "Medium. ", "Low. ", "OK. ", "Info. " };
        foreach (var part in new[] { "_events", "_attn" })
        {
            var rows = ((Panel)Field(View("overview"), part)).Children.OfType<Border>().ToList();
            var silent = rows.Where(r => !Under(r).OfType<TextBlock>().Any(t => levels.Any(l => Name(t).StartsWith(l)))).Select(r => string.Join(" / ", Under(r).OfType<TextBlock>().Select(Name))).ToList();
            Check("the level of each line on Home is said: " + part, rows.Count > 0 && silent.Count == 0, rows.Count + " lines, " + Few(silent));
        }

        var note = _w.Notice("info", "Something happened", true); Pump(50);
        var close = Under(note).OfType<Button>().First();
        var copy = close.ContextMenu?.Items.OfType<MenuItem>().Select(m => m.Header as string).ToList();
        Check("a notice's menu is on its Dismiss button too", copy != null && copy.Contains("Copy"), copy == null ? "no menu" : string.Join(",", copy));
        if (copy != null)
        {
            int asked = 0, refused = 0;
            // (the test never lets the menu itself open: it would be a window on the screen)
            close.AddHandler(FrameworkElement.ContextMenuOpeningEvent, new ContextMenuEventHandler((_, e) => { asked++; if (e.Handled) refused++; e.Handled = true; }), true);
            close.Focus(); Send(Key.Apps); Pump(50);
            Check("... where the menu key asks for it", asked == 1 && refused == 0, asked + " asked, " + refused + " refused");
        }
        close.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); Pump(300);
    }

    static void Chosen(string k)
    {
        _w.Go(k); Pump(100);
        if (k == "realtime") { ((RadioButton)Field(View(k), "_tabLog")).IsChecked = true; Pump(100); }
        var grid = Under(View(k)).OfType<DataGrid>().First(g => g.IsVisible);
        Check("a list tells a screen reader its keys: " + k, (UIElementAutomationPeer.CreatePeerForElement(grid).GetHelpText() ?? "").Contains("Enter opens"), UIElementAutomationPeer.CreatePeerForElement(grid).GetHelpText());
        grid.UnselectAll();
        grid.SelectedItems.Add(grid.Items[1]); grid.SelectedItems.Add(grid.Items[3]); Pump(50);
        var chosen = grid.SelectedItems.Cast<object>().ToHashSet();
        grid.ScrollIntoView(grid.Items[1]); grid.UpdateLayout();
        var cell = Under(grid).OfType<DataGridRow>().First(r => r.Item == grid.Items[1]);
        var at = cell.Item;
        Under(cell).OfType<DataGridCell>().First().Focus(); Pump(20);
        Send(Key.Tab, true); Pump(20);
        Check("sorting by keyboard starts on a heading: " + k, Focus is DataGridColumnHeader, Say(Focus));
        Send(Key.Right); Pump(10);
        foreach (var key in new[] { Key.Enter, Key.Space })
        {
            Send(key); Pump(100);
            Check("... the chosen rows are still chosen after " + key + ": " + k, chosen.SetEquals(grid.SelectedItems.Cast<object>()), grid.SelectedItems.Count + " of " + chosen.Count);
            Check("... and the keyboard is still on the heading: " + k, Focus is DataGridColumnHeader, Say(Focus));
        }
        Send(Key.Tab); Pump(50);
        Check("... and Tab goes back to the row it left: " + k, Above<DataGridRow>(Focus)?.Item == at, Say(Focus));
        if (k == "scan")        // (the same for the filter box, which makes the list anew in the same way)
        {
            var find = (TextBox)Field(View(k), "_filter");
            find.Text = "Invoice"; Pump(300);
            Check("... and after filtering: " + k, chosen.SetEquals(grid.SelectedItems.Cast<object>()), grid.SelectedItems.Count + " of " + chosen.Count);
            find.Text = ""; Pump(300);
        }
        grid.UnselectAll();
    }

    /// <summary>The headings of a list: one step before the rows, the arrows go along them, Enter and Space sort.</summary>
    static void Sorting()
    {
        typeof(KeyboardNavigation).GetProperty("AlwaysShowFocusVisual", Any)?.SetValue(null, true);      // (see Marked)
        foreach (var k in new[] { "scan", "check", "quarantine", "realtime" })
        {
            _w.Go(k); Pump(100);
            if (k == "realtime") { ((RadioButton)Field(View(k), "_tabLog")).IsChecked = true; Pump(100); }
            var grid = Under(View(k)).OfType<DataGrid>().First(g => g.IsVisible);
            grid.UnselectAll();
            Keyboard.Focus(Under(grid).OfType<DataGridCell>().First());
            Send(Key.Down); Pump(50);
            var row = Above<DataGridRow>(Focus)?.Item;
            string On() => (Focus as DataGridColumnHeader)?.Column.Header as string;
            string Help() => Focus is UIElement u ? UIElementAutomationPeer.CreatePeerForElement(u)?.GetHelpText() : null;
            string Order() => string.Join(",", grid.Columns.Select(c => c.SortDirection?.ToString()[..1] ?? "-"));
            var cols = grid.Columns.Where(c => c.Visibility == Visibility.Visible).Select(c => (string)c.Header).ToList();
            var was = Order();

            Send(Key.Tab, true); Pump(20);
            Check("Shift+Tab goes from a row to the heading that the list is sorted by: " + k, (Focus as DataGridColumnHeader)?.SortDirection != null, Say(Focus));
            Check("... which says so: " + k, Help() == "Sorted, descending" && Name(Focus as DependencyObject) == On(), Help() + " " + Name(Focus as DependencyObject));
            Send(Key.End); Pump(10); var last = On();
            Send(Key.Right); Pump(10);
            Check("... End and the right arrow stop at the last heading: " + k, last == cols[^1] && On() == last, last + " " + On());
            for (int i = 0; i < cols.Count + 2; i++) { Send(Key.Left); Pump(5); }
            Check("... the left arrow at the first: " + k, On() == cols[0], On());
            Send(Key.Right); Pump(10);
            Check("... and nothing was sorted or selected on the way: " + k, On() == cols[1] && Order() == was && grid.SelectedItem == row, On() + " " + Order());

            var by = ((DataGridColumnHeader)Focus).Column;
            Send(Key.Enter); Pump(50);
            var first = by.SortDirection; var top = grid.Items[0];
            Check("Enter sorts by the heading, and the keyboard stays on it: " + k, first != null && On() == cols[1] && grid.Columns.Count(c => c.SortDirection != null) == 1 && Help() == "Sorted, " + first.ToString().ToLowerInvariant(), Order() + " " + Say(Focus) + " " + Help());
            Send(Key.Space); Pump(50);
            Check("... Space turns it round: " + k, by.SortDirection != null && by.SortDirection != first && On() == cols[1], by.SortDirection);
            Check("... the words for it are right: " + k, ListKeysWords(by) == "Sorted by " + cols[1] + ", " + by.SortDirection.ToString().ToLowerInvariant(), ListKeysWords(by));
            Send(Key.Delete); Pump(20);
            Check("... Delete does nothing to the rows from there: " + k, On() == cols[1], Say(Focus));
            var head = (DataGridColumnHeader)Focus;
            var marked = Look(head);
            Send(Key.Tab); Pump(20);
            Check("Tab goes on to the row it came from: " + k, Above<DataGridRow>(Focus)?.Item == row && row != null, Say(Focus));
            Check("... and the heading was marked while it had the keyboard: " + k, marked.Length > 0 && !marked.SequenceEqual(Look(head)));
            Check("... and a click on a heading would not take the keyboard from it: " + k, !head.Focusable);
            Send(Key.Tab, true); Pump(20); Send(Key.Down); Pump(20);
            Check("... the down arrow goes there too: " + k, Above<DataGridRow>(Focus)?.Item == row, Say(Focus));
        }
        Mouse_();
    }

    static string ListKeysWords(DataGridColumn c) => (string)typeof(Ellis.MainWindow).Assembly.GetType("Ellis.Views.ListKeys").GetMethod("SortWords", Any)?.Invoke(null, new object[] { c });

    /// <summary>Sorting with the mouse is as it was, and leaves the keyboard alone.</summary>
    static void Mouse_()
    {
        _w.Go("quarantine"); Pump(100);
        var grid = Under(View("quarantine")).OfType<DataGrid>().First();
        var head = Under(grid).OfType<DataGridColumnHeader>().First(h => (h.Column?.Header as string) == "Name");
        Under(grid).OfType<DataGridCell>().First().Focus();
        typeof(ButtonBase).GetMethod("OnClick", Any).Invoke(head, null); Pump(50);
        Check("a click on a heading sorts", head.SortDirection == System.ComponentModel.ListSortDirection.Ascending, head.SortDirection);
        Check("... and the keyboard is not on the heading", Above<DataGridColumnHeader>(Focus) == null, Say(Focus));
    }

    /// <summary>Pages are drawn again all the time. What has the keyboard must keep it.</summary>
    static void Kept()
    {
        foreach (var k in Pages())
        {
            var lost = new List<string>();
            int n = Reachable(View(S.View)).Count;
            for (int i = 0; i < n; i++)
            {
                var all = Reachable(View(S.View));
                if (i >= all.Count) break;
                var c = all[i];
                if (c is DataGrid) continue;
                c.Focus();
                if (!c.IsKeyboardFocusWithin) continue;
                var name = Say(c);
                S.Mark("overview", "scan", "check", "realtime", "rtlog", "quarantine", "blocked", "harden", "settings", "other", "side", "navn", "scanprog");
                Pump(60);
                if (!(Focus is FrameworkElement { IsVisible: true } f && Name(f) == Name(c))) lost.Add(name + " -> " + Say(Focus));
            }
            Check("a page that is drawn again leaves the keyboard where it is: " + k, lost.Count == 0, Few(lost));
        }
        _w.Go("overview"); Pump(50); Nav("scan").Focus();
        var note = _w.Notice("info", "Something happened", true); Pump(50);
        Under(note).OfType<Button>().First().Focus(); Send(Key.Space); Pump(300);
        Check("closing a notice gives the keyboard back", Nav("scan").IsKeyboardFocused, Say(Focus));
        // (a button is off while it waits; WPF notices that only a moment later)
        _w.Go("other"); Pump(100);
        var go = (Button)Field(View("other"), "_linkGo");
        go.Focus(); go.IsEnabled = false; Pump(150); go.IsEnabled = true; Pump(50);
        Check("a button that was off while it waited gets the keyboard back", go.IsKeyboardFocused, Say(Focus));
        go.IsEnabled = false; Pump(150); Nav("other").Focus(); go.IsEnabled = true; Pump(50);
        Check("... but not when the user has gone elsewhere", Nav("other").IsKeyboardFocused, Say(Focus));
        // the one that had the keyboard is gone: its neighbour must not get it, the next press would be about another file
        _w.Go("settings"); ((Dictionary<string, RadioButton>)Field(View("settings"), "_tabs"))["protection"].IsChecked = true; Pump(100);
        var rows = (Panel)Field(View("settings"), "_allowList");
        var was = S.State["allowed"]?.DeepClone();
        void Allowed(params string[] names) { S.State["allowed"] = new JsonArray(names.Select(x => (JsonNode)new JsonObject { ["id"] = x, ["kind"] = "file", ["path"] = "C:\\x\\" + x }).ToArray()); Method(View("settings"), "RenderAllowed").Invoke(View("settings"), null); Pump(50); }
        Button Remove(int i) => Under(rows).OfType<Button>().ElementAt(i);
        Allowed("a.exe", "b.exe", "c.exe");
        Remove(1).Focus(); Allowed("b.exe", "c.exe");
        Check("the keyboard goes along with its file", Remove(0).IsKeyboardFocused, Say(Focus));
        Allowed("c.exe");
        Check("... and to no other file when that is gone", Focus == Field(View("settings"), "_allowFolder"), Say(Focus));
        S.State["allowed"] = was; Method(View("settings"), "RenderAllowed").Invoke(View("settings"), null);
    }

    static void Dialogs()
    {
        _w.Go("check"); Pump(50);
        Nav("check").Focus();
        foreach (var made in new Func<FrameworkElement>[] { () => new AgreeView(() => { }), () => new WelcomeView(() => { }) })
        {
            var page = made();
            _w.ShowOverlay(page); Pump(400);
            var what = page.GetType().Name;
            Check("the keyboard goes to the page on top: " + what, Above<UserControl>(Focus) == page, Say(Focus));
            var unseen = new List<string>();
            var on = Tour(false, unseen, Focus as UIElement);
            Check("... and stays in it: " + what, on.Count > 2 && on.All(x => Above<UserControl>(x) == page), Few(on.Where(x => Above<UserControl>(x) != page).Select(Say)));
            Check("... always in sight: " + what, unseen.Count == 0, Few(unseen));
            Check("... and nothing below it can be read: " + what, !Nav("check").IsVisible);
            _w.HideOverlay(); Pump(100);
            Check("... and back to where it was: " + what, Nav("check").IsKeyboardFocused, Say(Focus));
        }
        // where nothing had the keyboard before, as at the first start: the menu gets it, but only from somebody who uses the keyboard
        foreach (var mouse in new[] { true, false })
        {
            _w.ShowOverlay(new WelcomeView(() => { })); Pump(200);
            _w.GetType().GetField("_before", Any).SetValue(_w, null);
            Send(Key.Tab);
            if (mouse) ((UIElement)Focus).RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, Environment.TickCount, MouseButton.Left) { RoutedEvent = Mouse.PreviewMouseDownEvent });
            _w.HideOverlay(); Pump(100);
            Check(mouse ? "no line of the menu is marked for somebody with a mouse" : "... and one is for somebody with a keyboard", Nav("check").IsKeyboardFocused != mouse, Say(Focus));
        }
        // the question sheet's content, without its window (a real one would come to the front)
        string pressed = null;
        bool listen = true;
        EventManager.RegisterClassHandler(typeof(Button), ButtonBase.ClickEvent, new RoutedEventHandler((o, e) => { if (listen) { pressed = ((Button)o).Content as string; e.Handled = true; } }));
        foreach (var careful in new[] { false, true })
        {
            var sheet = new SheetWindow("Delete this?", new object[] { "It cannot be undone." }, "Delete", careful, careful);
            var inside = (FrameworkElement)sheet.Content;
            sheet.Content = null;
            var holder = new UserControl { Content = inside };
            _w.ShowOverlay(holder); Pump(200);
            var buttons = Under(holder).OfType<Button>().ToList();
            foreach (var b in buttons)
            {
                b.Focus(); pressed = null; Send(Key.Escape);
                Check("Escape is No, from " + b.Content, pressed == "Cancel", pressed);
                b.Focus(); pressed = null; Send(Key.Enter);
                Check("Enter presses the button that has the keyboard: " + b.Content, pressed == (string)b.Content, pressed);
            }
            _w.HideOverlay(); Pump(50);
        }
        listen = false;
    }

    /// <summary>What is cut off, or lies outside its page.</summary>
    static List<string> Cut(FrameworkElement page)
    {
        var bad = new List<string>();
        static object Tip(DependencyObject d) { for (; d != null; d = VisualTreeHelper.GetParent(d)) if (d is FrameworkElement { ToolTip: not null } e) return e.ToolTip; return null; }
        foreach (var e in Under(page).OfType<FrameworkElement>())
        {
            if (!e.IsVisible || e.ActualWidth < 1) continue;
            if (e is TextBlock { Text.Length: > 0 } t && Above<ScrollBar>(t) == null)
            {
                var full = new TextBlock { Text = t.Text, FontFamily = t.FontFamily, FontSize = t.FontSize, FontWeight = t.FontWeight, FontStyle = t.FontStyle };
                full.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                double wide = full.DesiredSize.Width;
                if (t.TextWrapping == TextWrapping.NoWrap && wide > t.ActualWidth + 1.5 && Tip(t) == null) bad.Add("cut, and no tooltip: " + Short(t.Text) + " " + t.ActualWidth.ToString("0") + " of " + wide.ToString("0"));
                if (t.TextWrapping == TextWrapping.NoWrap && t.ActualWidth < 24 && wide > 40) bad.Add("no room at all: " + Short(t.Text));
                if (t.TextWrapping != TextWrapping.NoWrap && t.ActualWidth < 60 && wide > 200) bad.Add("a word a line: " + Short(t.Text) + " " + t.ActualWidth.ToString("0"));
            }
            if (e is Button or ToggleButton or ComboBox or TextBlock && LayoutInformation.GetLayoutClip(e) is { } clip && !(e is TextBlock { TextWrapping: TextWrapping.NoWrap }) && (e.ActualWidth - clip.Bounds.Width > 1.5 || e.ActualHeight - clip.Bounds.Height > 1.5) && Tip(e) == null)
                bad.Add("clipped: " + (e is TextBlock c ? Short(c.Text) : Say(e)) + " " + clip.Bounds.Size + " of " + e.RenderSize);
            if (e is ButtonBase or TextBlock or ComboBox && Above<DataGrid>(e) == null)
            {
                var at = e.TransformToAncestor(page).TransformBounds(new Rect(e.RenderSize));
                if (at.Right > page.ActualWidth + 1 || at.Left < -1) bad.Add("beside the page: " + (e is TextBlock c2 ? Short(c2.Text) : Say(e)) + " " + at);
                // not in something that scrolls up and down: then it has to lie on the page
                if (Above<ScrollViewer>(e) == null && at.Bottom > page.ActualHeight + 1) bad.Add("below the page: " + (e is TextBlock c3 ? Short(c3.Text) : Say(e)) + " " + at);
            }
        }
        return bad;
    }
    static string Short(string s) => s.Length > 46 ? s[..46] + "…" : s;

    /// <summary>How many pages the first-run set-up has, with the ones for who asks for more.</summary>
    static int SetupPages(object welcome) => ((List<FrameworkElement>)Field(welcome, "_pages")).Count;

    static void Room()
    {
        // (the last one: Ellis's own extra large text, on a screen with 1280x680 to work with)
        foreach (var (what, wide, high, dpi, text) in new[] { ("the smallest window", 964.0, 581.0, 1.0, 1.0), ("144 dpi", 964.0, 581.0, 1.5, 1.0), ("a screen at 200%", 944.0, 453.0, 2.0, 1.0), ("extra large text", 1264.0, 641.0, 1.5, 1.21) })
        {
            VisualTreeHelper.SetRootDpi(_shell, new DpiScale(dpi, dpi));
            ((FrameworkElement)_shell.Child).LayoutTransform = new ScaleTransform(text, text);
            Size(wide, high); Pump(200);
            foreach (var k in Pages())
            {
                if (S.View is "scan" or "check" or "quarantine" || k.EndsWith("log"))
                {
                    var grid = Under(View(S.View)).OfType<DataGrid>().First(g => g.IsVisible);
                    grid.SelectedIndex = 0; Pump(150); _shell.UpdateLayout();
                    // a list that shows no row is no list
                    Check("a list has room for rows in " + what + ": " + k, grid.ActualHeight >= 32 + 2 * 34, grid.ActualHeight);
                }
                var bad = Cut(_shell);
                Check("nothing is cut off in " + what + ": " + k, bad.Count == 0, Few(bad));
            }
            foreach (var page in new FrameworkElement[] { new AgreeView(() => { }), new WelcomeView(() => { }) })
            {
                _w.ShowOverlay(page); Pump(300);
                for (int i = 1, all = page is WelcomeView ? SetupPages(page) : 1; i <= all; i++)
                {
                    if (page is WelcomeView wv) { Method(wv, "Go").Invoke(wv, new object[] { i }); Pump(60); }
                    _shell.UpdateLayout();
                    var bad = Cut(page);
                    Check("nothing is cut off in " + what + ": " + page.GetType().Name + " " + i, bad.Count == 0, Few(bad));
                }
                _w.HideOverlay();
            }
        }
        VisualTreeHelper.SetRootDpi(_shell, new DpiScale(1, 1));
        ((FrameworkElement)_shell.Child).LayoutTransform = Transform.Identity;
        Size(964, 581);
    }

    static void Moving()
    {
        var host = (FrameworkElement)Field(_w, "_host");
        bool was = SystemParameters.ClientAreaAnimation;
        var kept = typeof(SystemParameters).GetField("_clientAreaAnimation", Any);
        var seen = typeof(Motion).GetProperty("Seen", Any);
        bool saw = Motion.Seen;
        string Rest()
        {
            var o = new List<string>();
            foreach (var e in new[] { _shell }.Concat(Under(_shell).OfType<FrameworkElement>()).Where(x => x.IsVisible && Above<ScrollBar>(x) == null))
            {
                if (e.HasAnimatedProperties && e.Name != "cursor" && (double)e.GetAnimationBaseValue(UIElement.OpacityProperty) != e.Opacity) o.Add("half transparent: " + e.GetType().Name);
                if (e.RenderTransform is TranslateTransform { HasAnimatedProperties: true } t && (Math.Abs(t.X) > 0.01 || Math.Abs(t.Y) > 0.01) && !ReferenceEquals(e, Field(_w, "_marker")) && e.Name == "") o.Add("not at its place: " + e.GetType().Name + " " + t.X + "," + t.Y);
            }
            if (host.Opacity != 1 || !host.RenderTransform.Value.IsIdentity) o.Add("the page: " + host.Opacity + " " + host.RenderTransform.Value);
            return string.Join(", ", o.Distinct());
        }
        try
        {
            kept.SetValue(null, true); seen.SetValue(null, true);        // (this window is never on the screen)
            _w.Go("overview"); Pump(20); _w.Go("settings");
            Pump(30);
            bool moved = host.Opacity < 1;
            Check("a page comes in softly", moved, host.Opacity);
            foreach (var wait in new[] { 0, 5, 30, 90 })
            {
                for (int i = 0; i < 24; i++) { _w.Go(ViewKeys.All[i % ViewKeys.All.Length]); if (wait > 0) Pump(wait); }
                Pump(800);
                Check("switching every " + wait + " ms leaves nothing half-way", Rest() == "", Rest());
                var mark = (FrameworkElement)Field(_w, "_marker");
                double at = ((TranslateTransform)mark.RenderTransform).Y, line = Nav(S.View).TranslatePoint(new Point(0, 0), (UIElement)Field(_w, "_menu")).Y;
                Check("... and the menu's marker is at the open page", Math.Abs(at - line) < 0.6, at + " and " + line);
            }
            // the animations are switched off while a page comes in
            _w.Go("overview"); Pump(20); _w.Go("check"); Pump(20);
            kept.SetValue(null, false);
            _w.Go("settings"); Pump(900);
            Check("switching the animations off while a page comes in leaves nothing half-way", Rest() == "", Rest());
            foreach (var k in ViewKeys.All)
            {
                _w.Go(k); _shell.UpdateLayout();
                Check("... " + k, Rest() == "", Rest());
            }
            _w.ShowOverlay(new WelcomeView(() => { }));
            Check("... and the first-run page", Rest() == "", Rest());
            _w.HideOverlay();
            var note = _w.Notice("info", "Something happened", true);
            Check("... and a notice", note.Opacity == 1 && !note.HasAnimatedProperties);
            Under(note).OfType<Button>().First().RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            Check("... which goes at once", note.Parent == null);
        }
        finally { kept.SetValue(null, was); seen.SetValue(null, saw); }
    }

    [DllImport("user32.dll")] static extern int GetGuiResources(IntPtr process, int which);

    static void Long()
    {
        using var me = Process.GetCurrentProcess();
        (long mem, int handles, int gdi, int user) Now()
        {
            Pump(500);
            for (int i = 0; i < 3; i++) { GC.Collect(); GC.WaitForPendingFinalizers(); Pump(30); }
            me.Refresh();
            return (GC.GetTotalMemory(true), me.HandleCount, GetGuiResources(me.Handle, 0), GetGuiResources(me.Handle, 1));
        }
        void Round(int n) { for (int i = 0; i < n; i++) { _w.Go(ViewKeys.All[i % ViewKeys.All.Length]); Pump(8); } }
        Round(90);
        var a = Now();
        var clock = Stopwatch.StartNew();
        Round(300);
        long ms = clock.ElapsedMilliseconds;
        var b = Now();
        Info(a + " " + b + " " + ms + " ms");
        Check("300 switches of pages leave no memory behind", b.mem - a.mem < 1_500_000, (b.mem - a.mem) / 1024 + " KB more");
        Check("... nor handles", b.handles - a.handles < 15 && b.gdi - a.gdi < 5 && b.user - a.user < 5, a + " then " + b);
    }
}
