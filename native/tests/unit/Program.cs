// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
// Tests of the native window's own code, with a stand-in engine (fake_engine.py). No window is shown, nothing outside
// the scratch folder given on the command line is written, and no Ellis engine runs.
//   dotnet UnitTests.dll <python.exe> <fake_engine.py> <scratch folder>
// Prints one PASS or FAIL line per check; the exit code is the number of failures.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Ellis.Core;
using Ellis.Engine;
using Ellis.Views;

static class Program
{
    internal const BindingFlags Any = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static;
    static int _failed;
    static Store S => Store.I;

    internal static void Check(string what, bool ok, object got = null)
    {
        if (!ok) _failed++;
        Console.WriteLine((ok ? "PASS  " : "FAIL  ") + what + (ok || got == null ? "" : "   got: " + got));
    }
    internal static object Field(object o, string name) => o.GetType().GetField(name, Any).GetValue(o);
    internal static string Text(object o, string name) => ((TextBlock)Field(o, name)).Text;
    internal static JsonObject Obj(string s) => (JsonObject)JsonNode.Parse(s);
    internal static void Pump(int ms)
    {
        var f = new DispatcherFrame();
        var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(ms) };
        t.Tick += (_, _) => { t.Stop(); f.Continue = false; };
        t.Start();
        Dispatcher.PushFrame(f);
    }

    [STAThread]
    static int Main(string[] a)
    {
        var scratch = a[2];
        // Setup and the uninstaller work on copies of the registry keys and folders in here, never on the real ones
        Environment.SetEnvironmentVariable("ELLIS_SETUP_SANDBOX", Path.Combine(scratch, "sandbox"));
        Ellis.MainWindow.ShowTray = false;
        TextSize.OfWindows = () => 1;                                 // whatever is set on the PC that runs the tests
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
        var ellis = typeof(Store).Assembly;
        typeof(Application).GetField("_resourceAssembly", Any).SetValue(null, ellis);
        typeof(System.Windows.Navigation.BaseUriHelper).GetProperty("ResourceAssembly", Any).SetValue(null, ellis);
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("/Ellis;component/Themes/Styles.xaml", UriKind.Relative) });
        Theme.Apply("modern");
        if (a.Length > 3 && a[3] == "drawing")
        {
            DrawingTests.Run(app, Check);
            Console.WriteLine(_failed == 0 ? "ALL PASSED" : _failed + " FAILED");
            Console.Out.Flush();
            Environment.Exit(_failed);
        }
        app.DispatcherUnhandledException += (_, e) => { Check("no unhandled error", false, e.Exception); e.Handled = true; };

        // Akari's pictures are made by the release build; a blank one stands in for them here
        var blank = System.Windows.Media.Imaging.BitmapSource.Create(1, 1, 96, 96, System.Windows.Media.PixelFormats.Bgra32, null, new byte[4], 4);
        blank.Freeze();
        typeof(Ellis.Controls.Akari).GetField("_still", Any).SetValue(null, blank);

        if (a.Length > 3 && a[3] == "setup")                      // tests/test_deep_setup_more.py
        {
            SetupTests.Run(scratch, Check);
            Console.WriteLine(_failed == 0 ? "ALL PASSED" : _failed + " FAILED");
            Console.Out.Flush();
            Environment.Exit(_failed);
        }
        SilentEngine(a[0], Path.Combine(scratch, "engine-x"));
        var client = new EngineClient();
        var psi = new ProcessStartInfo(a[0]) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true };
        psi.ArgumentList.Add("-I");
        psi.ArgumentList.Add(a[1]);
        var engine = Process.Start(psi);
        typeof(EngineClient).GetField("_proc", Any).SetValue(client, engine);
        typeof(EngineClient).GetField("_in", Any).SetValue(client, engine.StandardInput);
        engine.StandardInput.AutoFlush = true;
        new Thread(() => typeof(EngineClient).GetMethod("ReadLoop", Any).Invoke(client, new object[] { engine })) { IsBackground = true }.Start();
        S.State = Obj("""{"realtime_on":true,"protection":{"state":"protected","problems":[]},"settings":{}}""");

        try
        {
            if (a.Length > 3 && a[3] == "spoken") { SpokenWindow.Run(); return Done(); }       // tests/test_last_native_window.py
            if (a.Length > 3 && a[3] == "questions") { QuestionTests.Run(a.Length > 4 ? a[4] : null, a.Length > 5 ? a[5] : null); return Done(); }       // tests/test_questions.py
            if (a.Length > 3 && a[3] == "hands") { HandsWindow.Run(client, a.Length > 4 ? a[4] : null); return Done(); }       // tests/test_native_window_hands.py
            if (a.Length > 3) { MoreWindow.Run(app, client); return Done(); }       // tests/test_deep_native_window_more.py
            Ids();
            HalfPair();
            Dialog(client);
            SecondStart();
            HandOver();
            StandStill();
            GiveBackMemory();
            SmallReserve();
            PicturesLetGo();
            Icon();
            ManyFiles();
            QuarantinePages.Run(Check, Pump);
            Uninstall(Path.Combine(scratch, "sandbox"));
            StartChoice();
            InstallFolder(scratch);
            Unpack(Path.Combine(scratch, "unpack"));
            Relaunch(Path.Combine(scratch, "inst"));
            foreach (var code in new[] { 1260, 4551, 4559, 4581 })
            {
                var said = EngineClient.WhyNoStart(new System.ComponentModel.Win32Exception(code));
                Check("an engine that Windows blocks is explained " + code, said.Contains("Windows blocked") && said.Contains("not protecting") && said.Contains("Do not turn that protection off"), said);
            }
            Check("another reason is told as it is", EngineClient.WhyNoStart(new IOException("disk full")).EndsWith("disk full"));
            EngineCrash(engine, client);
        }
        catch (Exception e) { Check("the tests ran to the end", false, e); }
        finally { try { engine.Kill(); } catch { } }
        return Done();
    }

    /// <summary>An animation without an end moves only while its element is shown and the window can be seen.</summary>
    static void StandStill()
    {
        var dot = new System.Windows.Controls.Border { Width = 20, Height = 20 };
        using var src = new System.Windows.Interop.HwndSource(new System.Windows.Interop.HwndSourceParameters("Ellis unit test") { WindowStyle = unchecked((int)0x80000000), Width = 50, Height = 50 }) { RootVisual = dot };
        Pump(50);
        Motion.Loop(dot, UIElement.OpacityProperty, new System.Windows.Media.Animation.DoubleAnimation(0, 1, TimeSpan.FromSeconds(20)) { RepeatBehavior = System.Windows.Media.Animation.RepeatBehavior.Forever }, dot);
        bool Moves() { Pump(100); var before = dot.Opacity; Pump(400); return dot.Opacity != before; }
        Check("an animation moves while it is shown", Moves(), dot.Opacity);
        int told = 0;
        void Told() => told++;
        Motion.Changed += Told;
        Motion.Set(false); Motion.Set(false);
        Check("... stands still when another window covers Ellis", !Moves(), dot.Opacity);
        Motion.Set(true);
        Check("... goes on afterwards", Moves(), dot.Opacity);
        Motion.Changed -= Told;
        Check("each change is told once", told == 2, told);
        dot.Visibility = Visibility.Collapsed;
        Check("... stands still on a page that is not open", !Moves(), dot.Opacity);
        dot.Visibility = Visibility.Visible;
        Check("... and goes on when it is", Moves(), dot.Opacity);
        var uncovered = typeof(Motion).GetMethod("Uncovered", Any);
        Check("a window that is nowhere on top is covered", !(bool)uncovered.Invoke(null, new object[] { src.Handle }), "uncovered");
        Check("no answer from Windows counts as seen", (bool)uncovered.Invoke(null, new object[] { IntPtr.Zero }), "covered");
        // Behind a game WPF says that a window is active although Windows keeps the game in front: Ellis then drew for nobody.
        var behind = new Window { Width = 60, Height = 60, ShowInTaskbar = false };
        var handle = new System.Windows.Interop.WindowInteropHelper(behind).EnsureHandle();      // there, but not on top anywhere
        typeof(Window).GetMethod("HandleActivate", Any)?.Invoke(behind, new object[] { true });
        bool says = behind.IsActive;
        bool can = (bool)typeof(Motion).GetMethod("CanBeSeen", Any).Invoke(null, new object[] { handle });
        behind.Close();
        Check("WPF can be made to say that the window is active", says, says);
        Check("... which does not make a window visible that is nowhere on top", !can, can);
    }

    /// <summary>What .NET has not cleaned up yet is given back while nobody can see the window, and never while it can be seen.</summary>
    static void GiveBackMemory()
    {
        var after = typeof(Motion).GetField("_tidyAfter", Any); var every = typeof(Motion).GetField("_tidyEvery", Any);
        var was = (after.GetValue(null), every.GetValue(null));
        after.SetValue(null, TimeSpan.FromMilliseconds(150)); every.SetValue(null, TimeSpan.FromMilliseconds(150));
        static void Litter(int mb) { for (int i = 0; i < mb * 1024; i++) GC.KeepAlive(new byte[1000]); }
        int Full() => GC.CollectionCount(GC.MaxGeneration);
        bool Card() => System.Windows.Media.RenderOptions.ProcessRenderMode == System.Windows.Interop.RenderMode.Default;
        try
        {
            Motion.Set(true); Litter(40);
            int n = Full(); Pump(500);
            Check("memory is left alone while the window can be seen", Full() == n, Full() - n);
            Check("... and the graphics card is used", Card());
            Motion.Set(false); Pump(20);
            Check("the graphics card is kept when the window is only covered for a moment", Card());
            Pump(480);
            Check("... and let go when it stays out of sight: its driver takes 60 to 100 MB", !Card());
            int once = Full();
            Check("... is given back when it cannot", once > n, once - n);
            Pump(700);
            Check("... not again when there is next to nothing", Full() == once, Full() - once);
            Litter(40); Pump(500);
            Check("... again when more has come together", Full() > once, Full() - once);
            Motion.Set(true);
            Check("the graphics card is back at once when the window is seen again", Card());
            Litter(40); int seen = Full(); Pump(500);
            Check("... and no more once the window is seen again", Full() == seen, Full() - seen);
        }
        finally { Motion.Set(true); after.SetValue(null, was.Item1); every.SetValue(null, was.Item2); }
    }

    /// <summary>.NET cleans up after about 4 MB of new objects (Gen0MaxBudget), not only when the processor's cache is full.</summary>
    static void SmallReserve()
    {
        int n = GC.CollectionCount(0);
        for (int i = 0; i < 60 * 1024; i++) GC.KeepAlive(new byte[1000]);
        n = GC.CollectionCount(0) - n;
        Check("60 MB of new objects are cleaned up in small portions", n >= 10, n);
    }

    /// <summary>Akari's pictures (about 12 MB for each animation) are only kept while she can be seen.</summary>
    static void PicturesLetGo()
    {
        var t = typeof(Ellis.Controls.Akari);
        var after = t.GetField("_restAfter", Any); var was = after.GetValue(null);
        after.SetValue(null, TimeSpan.FromMilliseconds(150));
        var loading = (Dictionary<string, Task<System.Windows.Media.Imaging.BitmapSource[]>>)t.GetField("Loading", Any).GetValue(null);
        static System.Windows.Media.Imaging.BitmapSource[] Pictures() => Enumerable.Range(0, 80).Select(i =>
        {
            var b = System.Windows.Media.Imaging.BitmapSource.Create(1, 1, 96, 96, System.Windows.Media.PixelFormats.Bgra32, null, new byte[] { (byte)i, 0, 0, 255 }, 4);
            b.Freeze();
            return b;
        }).ToArray();
        // (the pictures themselves are made by the release build)
        loading["focus"] = Task.FromResult(Pictures());
        loading["scan"] = Task.FromResult(Pictures());
        var akari = new Ellis.Controls.Akari { Width = 20, Height = 20 };
        using var src = new System.Windows.Interop.HwndSource(new System.Windows.Interop.HwndSourceParameters("Ellis unit test") { WindowStyle = unchecked((int)0x90000000), PositionX = -3000, PositionY = -3000, Width = 50, Height = 50 }) { RootVisual = akari };
        try
        {
            bool Kept() => Field(akari, "_frames") != null;
            bool Moves() { var s = akari.Source; Pump(300); return !ReferenceEquals(s, akari.Source); }
            akari.Clip = "focus"; Pump(100);
            Check("Akari moves", Moves() && Kept());
            Pump(400);
            Check("... and keeps her pictures while she can be seen", Moves() && Kept());
            Motion.Set(false); Pump(500);
            var last = akari.Source;
            Check("out of sight they are let go", !Kept() && last != null);
            akari.Clip = "scan"; Pump(500);
            Check("... those of another animation, too", !Kept() && akari.Source != null);
            Motion.Set(true); Pump(100);
            Check("in sight again she goes on", Kept() && Moves());
            akari.Visibility = Visibility.Collapsed; Pump(500);
            Check("the same on a page that is not open", !Kept());
            akari.Visibility = Visibility.Visible; Pump(100);
            Check("... and when it opens again", Kept() && Moves());
            Motion.Set(false); Pump(50); Motion.Set(true); Pump(400);
            Check("a short look elsewhere changes nothing", Kept() && Moves());
            akari.Clip = "still"; Pump(300);
            Check("standing still she needs none", !Kept() && ReferenceEquals(akari.Source, Ellis.Controls.Akari.Still));
        }
        finally { Motion.Set(true); after.SetValue(null, was); loading.Remove("focus"); loading.Remove("scan"); }
        var cache = (Dictionary<string, WeakReference<System.Windows.Media.Imaging.BitmapSource[]>>)t.GetField("Cache", Any).GetValue(null);
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        void Put() => cache["burst"] = new(Pictures());
        Put();
        GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
        Check("an animation that nobody plays takes no memory", !cache["burst"].TryGetTarget(out _));
        cache.Remove("burst");
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")] static extern IntPtr SendMessageW(IntPtr h, int msg, IntPtr w, IntPtr l);

    /// <summary>The icon beside the clock is made with Windows' own functions. Here it is never shown.</summary>
    static void Icon()
    {
        var names = typeof(Store).Assembly.GetReferencedAssemblies().Select(x => x.Name).ToList();
        Check("Ellis does not load Windows Forms for its icon", !names.Any(x => x.StartsWith("System.Windows.Forms") || x.StartsWith("System.Drawing")), string.Join(" ", names));
        int Size(string n) => System.Runtime.InteropServices.Marshal.SizeOf(typeof(TrayIcon).GetNestedType(n, Any));
        Check("what Windows is given has the right size", Size("NotifyData") == 976 && Size("IconInfo") == 32, Size("NotifyData") + " " + Size("IconInfo"));

        var orange = System.Windows.Media.Color.FromRgb(0xd9, 0x53, 0x2c);
        var bits = new byte[32 * 32 * 4];
        TrayIcon.Picture(32, orange).CopyPixels(bits, 32 * 4, 0);
        string At(int x, int y) { int i = (y * 32 + x) * 4; return $"{bits[i + 3]:x2}{bits[i + 2]:x2}{bits[i + 1]:x2}{bits[i]:x2}"; }
        Check("the icon: a tile in the colour, a white tick, nothing at the corners", At(16, 6) == "ffd9532c" && At(14, 19) == "ffffffff" && At(0, 0) == "00000000", At(16, 6) + " " + At(14, 19) + " " + At(0, 0));

        int opened = 0, asked = 0;
        using var icon = new TrayIcon(() => opened++, () => { asked++; return new TrayIcon.Item[0]; }, visible: false);
        icon.Set(orange, new string('x', 500));                 // (longer than Windows takes)
        Check("Windows makes an icon of it", (IntPtr)Field(icon, "_icon") != IntPtr.Zero);
        var h = ((System.Windows.Interop.HwndSource)Field(icon, "_window")).Handle;
        void Say(int what) => SendMessageW(h, (int)typeof(TrayIcon).GetField("Callback", Any).GetValue(null), IntPtr.Zero, (IntPtr)what);
        Say(0x200); Say(0x201); Say(0x202); Say(0x204);
        Check("moving over it and single buttons do nothing", opened == 0 && asked == 0, opened + " " + asked);
        Say(0x400);
        Check("a click opens Ellis", opened == 1 && asked == 0, opened);
        Say(0x401);
        Check("... Enter does, too", opened == 2, opened);
        var data = typeof(TrayIcon).GetMethod("Data", Any).Invoke(icon, new object[] { 0u });
        Check("a text that is too long is cut", ((string)Field(data, "Tip")).Length == 127, ((string)Field(data, "Tip")).Length);
        Check("the number of the icon stays 1 (Windows remembers by it if the user wants to see it)", (uint)Field(data, "Id") == 1);
        icon.Notify("a", "b", true);                            // not there: says nothing and breaks nothing
        icon.Dispose(); icon.Dispose();
        icon.Set(orange, "x");
        Check("after its end it does nothing", (IntPtr)Field(icon, "_icon") == IntPtr.Zero);
    }

    static int Done()
    {
        Console.WriteLine(_failed == 0 ? "ALL PASSED" : _failed + " FAILED");
        Console.Out.Flush();
        Environment.Exit(_failed);
        return _failed;
    }

    /// <summary>The engine's ids are text ("r1", "f1", "e7"). Read as numbers they were all 0, so a page showed only
    /// the last item, and a check with a critical finding could say "No problems found".</summary>
    static void Ids()
    {
        var scan = new ScanView(); var check = new CheckView();
        S.HandleEvent(Obj("""{"type":"scan_start","label":"Scan","total":3}"""));
        int i = 0;
        foreach (var level in new[] { "critical", "high", "medium" })
            S.HandleEvent(Obj($$"""{"type":"scan_result","item":{"id":"r{{++i}}","path":"C:\\x\\f{{i}}.exe","name":"f{{i}}.exe","level":"{{level}}","score":90} }"""));
        S.HandleEvent(Obj("""{"type":"scan_done","counts":{"critical":1,"high":1,"medium":1},"files":3,"seconds":1}"""));
        Check("every scan result is kept", S.Results.Count == 3, S.Results.Count);
        Check("open threats are counted", S.OpenThreats() == 2, S.OpenThreats());
        scan.Render(new HashSet<string> { "scan" });
        var grid = Field(scan, "_grid");
        Check("the Scan page lists every result", (int)grid.GetType().GetProperty("Count").GetValue(grid) == 3, grid.GetType().GetProperty("Count").GetValue(grid));

        S.HandleEvent(Obj("""{"type":"findings","label":"x","items":[{"id":"f4","level":"critical","title":"A"},{"id":"f5","level":"high","title":"B"},{"id":"f6","level":"ok","title":"C"}]}"""));
        Check("every finding is kept", S.Findings.Count == 3, S.Findings.Count);
        Check("a check with a critical finding does not say all is well", !Text(check, "_status").Contains("No problems found"), Text(check, "_status"));

        for (i = 7; i < 10; i++)
            S.HandleEvent(Obj($$"""{"type":"rt_event","item":{"id":"e{{i}}","level":"high","title":"ev{{i}}","path":"C:\\x\\e{{i}}.exe"} }"""));
        var apply = typeof(Actions).GetMethod("ApplyQuarantineResults", Any);
        apply.Invoke(null, new object[] { JsonNode.Parse("""[{"id":"e7","ok":true}]"""), false });
        apply.Invoke(null, new object[] { JsonNode.Parse("""[{"id":"r1","ok":true}]"""), false });
        Pump(300);
        var events = string.Join(",", S.Events.Where(e => J.Bool(e, "quarantined")).Select(e => J.Str(e, "id")));
        Check("quarantining one event marks that one", events == "e7", events);
        var results = string.Join(",", S.Results.Where(r => J.Bool(r.Value, "quarantined")).Select(r => J.Str(r.Value, "id")));
        Check("quarantining one result marks that one", results == "r1", results);
        foreach (var id in new[] { "r1", "r2" })
        {
            var ex = (Expander)Actions.ReportBlock(JsonValue.Create(id), false);
            ex.IsExpanded = true;
            Pump(500);
            Check("the report shown for " + id + " is its own", ((TextBox)ex.Content).Text == "report for " + id, ((TextBox)ex.Content).Text);
        }
    }

    /// <summary>NTFS allows a file name with half of a surrogate pair; it must not hide the detection.</summary>
    static void HalfPair()
    {
        var sv = new ScanView();
        S.HandleEvent(Obj("""{"type":"scan_start","label":"Scan","kind":"threat","total":3}"""));
        S.HandleEvent(Obj("""{"type":"scan_done","counts":{},"files":3,"seconds":1,"errors":2,"folders_unread":1}"""));
        Check("a scan says what it could not open", Text(sv, "_status").Contains("2 files could not be scanned. 1 folder could not be opened."), Text(sv, "_status"));
        Check("... also in the animation", Text(Field(sv, "_sv"), "_summary").Contains("1 folder could not be opened."), Text(Field(sv, "_sv"), "_summary"));
        int unseen = S.UnseenAlerts;
        S.View = "overview";
        S.HandleEvent(Obj("""{"type":"scan_result","item":{"id":"r50","path":"C:\\x\\evil\ud800.exe","name":"evil\ud800.exe","level":"critical"}}"""));
        S.HandleEvent(Obj("""{"type":"rt_event","item":{"id":"e50","level":"critical","title":"evil\ud800.exe","path":"C:\\evil\ud800.exe"}}"""));
        Check("a result with an odd file name is kept", S.Results.ContainsKey("r50"));
        Check("an alert with an odd file name is counted", S.UnseenAlerts == unseen + 1, S.UnseenAlerts);
        var b = new BlockedView();
        S.Gate = Obj("""{"ok":true,"mode":"block","held":[{"pid":5,"name":"evil\ud800.exe","path":"C:\\evil\ud800.exe"}],"locked":[],"allowed":[]}""");
        Exception err = null;
        try { b.Render(new HashSet<string> { "blocked" }); } catch (Exception e) { err = e; }
        Check("the Blocked programs page draws", err == null, err?.GetType().Name);
    }

    /// <summary>While a file dialog is open, the engine's other answers must still arrive.</summary>
    static void Dialog(EngineClient client)
    {
        long ms = -1;
        client.DialogHandler = dlg =>
        {
            var sw = Stopwatch.StartNew();
            client.Call("poll").ContinueWith(t => ms = sw.ElapsedMilliseconds, TaskScheduler.Default);
            Pump(2500);
            return null;
        };
        _ = client.Call("dialog");
        Pump(3500);
        Check("a call is answered while a file dialog is open", ms >= 0 && ms < 1500, ms + " ms");
    }

    /// <summary>Ellis running as administrator holds a mutex an ordinary start may not open.</summary>
    static void SecondStart()
    {
        var name = @"Local\EllisUnitTest." + Environment.ProcessId;
        Check("no other Ellis: start", !Ellis.App.AlreadyRunning(name));
        var sec = new System.Security.AccessControl.MutexSecurity();
        sec.AddAccessRule(new System.Security.AccessControl.MutexAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-18"),
            System.Security.AccessControl.MutexRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        using var m = MutexAcl.Create(false, name, out _, sec);
        bool? got = null;
        try { got = Ellis.App.AlreadyRunning(name); } catch (Exception) { }
        Check("an Ellis whose mutex cannot be opened counts as running", got == true, got);
    }

    /// <summary>Clicking Ellis while another one is there: it shows itself, or the user is told. Before, an Ellis that
    /// did not answer, or was only just closing, made the click do nothing at all.</summary>
    static void HandOver()
    {
        var m = @"Local\EllisUnitTest.M" + Environment.ProcessId; var e = @"Local\EllisUnitTest.E" + Environment.ProcessId;
        Check("no other Ellis: starts", Ellis.App.HandOver(m, e, false, 0) == Ellis.App.Other.None);
        var held = new Mutex(false, m);
        using var ev = new EventWaitHandle(false, EventResetMode.AutoReset, e);
        Check("an Ellis that does not take the message is noticed", Ellis.App.HandOver(m, e, false, 500) == Ellis.App.Other.Silent);
        Check("... and the message is taken back", !ev.WaitOne(0));
        bool shown = false;
        var t = new Thread(() => { shown = ev.WaitOne(8000); }) { IsBackground = true };
        t.Start();
        Check("an Ellis that listens takes over", Ellis.App.HandOver(m, e, false, 5000) == Ellis.App.Other.Shown && shown);
        new Thread(() => { Thread.Sleep(900); held.Dispose(); }) { IsBackground = true }.Start();
        Check("one that is just closing is waited for", Ellis.App.HandOver(m, e, true, 8000) == Ellis.App.Other.None);
        var w = @"Local\EllisUnitTest.W" + Environment.ProcessId;
        Check("the first window is the only one", Ellis.App.TakeWindow(w));
        Check("... and a second start is not", !Ellis.App.TakeWindow(w));
        var late = new Thread(() => { Thread.Sleep(1500); using var le = new EventWaitHandle(false, EventResetMode.AutoReset, e + "L"); le.WaitOne(8000); }) { IsBackground = true };
        late.Start();
        Check("one that is still starting is waited for", Ellis.App.HandOver(w, e + "L", false, 100, 9000) == Ellis.App.Other.Shown);
        Ellis.App.FreeWindow();
        Check("a window whose engine ended lets a new one start", Ellis.App.HandOver(w, e, false, 0) == Ellis.App.Other.None && Ellis.App.TakeWindow(w));
        Ellis.App.FreeWindow();
        using (new EventWaitHandle(false, EventResetMode.AutoReset, w + "E"))
            Check("a name that cannot be used does not keep Ellis from starting", Ellis.App.TakeWindow(w + "E"));
        Check("a drive from Explorer stays a drive", Ellis.App.WholePath("Q:\"") == @"Q:\" && Ellis.App.WholePath(@"Q:\a b\x.txt") == @"Q:\a b\x.txt");
        var name = "EllisUnitSetup" + Environment.ProcessId;
        var sec = new System.Security.AccessControl.MutexSecurity();
        sec.AddAccessRule(new System.Security.AccessControl.MutexAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-18"),
            System.Security.AccessControl.MutexRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        using var admin = MutexAcl.Create(false, @"Local\" + name + ".sandbox", out _, sec);
        bool? first = null;
        try { first = Ellis.Setup.Inst.SingleInstance(name); } catch (Exception) { }
        Check("a Setup that runs as administrator counts as open", first == false, first);
    }

    /// <summary>An engine that ends without a word: its files are unpacked again at the next start.</summary>
    static void SilentEngine(string python, string dir)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, ".complete"), "x");
        var c = new EngineClient();
        var psi = new ProcessStartInfo(python) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        psi.ArgumentList.Add("-I"); psi.ArgumentList.Add("-c"); psi.ArgumentList.Add("pass");
        using var p = Process.Start(psi);
        typeof(EngineClient).GetField("_dir", Any)?.SetValue(c, dir);
        typeof(EngineClient).GetMethod("ReadLoop", Any).Invoke(c, new object[] { p });
        Check("an engine that ends without a word is unpacked again", !File.Exists(Path.Combine(dir, ".complete")));
    }

    static void ManyFiles()
    {
        var parts = typeof(Actions).GetMethod("InParts", Any);
        if (parts == null) { Check("more than 1000 files go to quarantine in parts", false); return; }
        var ids = Enumerable.Range(1, 2300).Select(i => (JsonNode)JsonValue.Create("r" + i)).ToList();
        var t = (Task<JsonNode>)parts.Invoke(null, new object[] { "quarantine", ids, 500 });
        for (int i = 0; i < 50 && !t.IsCompleted; i++) Pump(100);
        var got = t.IsCompleted ? ((JsonArray)t.Result).Select(x => J.Str(x, "id")).Distinct().Count() : -1;
        Check("more than 1000 files go to quarantine in parts", got == 2300, got);
    }

    /// <summary>A whole uninstall in the sandbox, with a helper that cannot answer (this build carries no engine).</summary>
    static void Uninstall(string sandbox)
    {
        var f = Path.Combine(sandbox, "Programs", "Ellis"); var data = Environment.GetEnvironmentVariable("ELLIS_DATA_DIR");
        void Put(params string[] parts) { var p = Path.Combine(parts); Directory.CreateDirectory(Path.GetDirectoryName(p)); File.WriteAllText(p, "x"); }
        Put(f, "Ellis.exe"); Put(f, "uninstall.exe"); Put(f, "_internal", "other.dll");
        File.WriteAllText(Path.Combine(f, "installed-files.txt"), "# Ellis 1.7.7 - files\nEllis.exe\n");
        Put(data, "settings.json"); Put(data, "gatekeeper.json"); Put(data, "native", "engine-abc", "app", "x.py"); Put(data, "held.log");
        var un = new Ellis.Setup.Uninstaller(f);
        bool ok;
        using (new FileStream(Path.Combine(data, "held.log"), FileMode.Open, FileAccess.Read, FileShare.None)) ok = un.Run(deleteData: true);
        var s = un.Snapshot();
        var said = string.Join(" | ", s.Summary.Select(x => x.Item1 + ": " + x.Item2));
        Check("the uninstall finishes", ok && !File.Exists(Path.Combine(f, "Ellis.exe")), s.Error);
        Check("another program's _internal and uninstall.exe stay", File.Exists(Path.Combine(f, "_internal", "other.dll")) && File.Exists(Path.Combine(f, "uninstall.exe")));
        Check("without an answer from the helper, Gatekeeper's list is kept", File.Exists(Path.Combine(data, "gatekeeper.json")));
        Check("... and the user hears that a file may still be blocked", said.Contains("Gatekeeper: ") && said.Contains("may still be stopped"), said);
        Check("... and that the hardening could not be checked", said.Contains("could not check whether its Windows hardening"), said);
        Check("what could not be deleted is named", said.Contains("Not deleted: held.log"), said);
        Check("the rest of the data is gone", !File.Exists(Path.Combine(data, "settings.json")) && !Directory.Exists(Path.Combine(data, "native")));
        File.Delete(Path.Combine(data, "held.log")); File.Delete(Path.Combine(data, "gatekeeper.json"));

        Put(f, "Ellis.exe"); Put(f, "_internal", "old.dll"); Put(data, "settings.json"); Put(data, "native", "engine-abc", "x.py");
        File.WriteAllText(Path.Combine(f, "installed-files.txt"), "# Ellis 1.6.0 - files\nEllis.exe\n_internal\\old.dll\nuninstall.exe\n");
        ok = new Ellis.Setup.Uninstaller(f).Run();
        Check("an earlier version's own _internal and uninstall.exe go", ok && !Directory.Exists(f));
        Check("the unpacked engine goes, the settings stay", !Directory.Exists(Path.Combine(data, "native", "engine-abc")) && File.Exists(Path.Combine(data, "settings.json")));
        File.Delete(Path.Combine(data, "settings.json"));

        var r = Ellis.Setup.Uninstaller.Released(Obj("""{"freed":2,"stuck":["C:\\a.exe"],"unread":""}"""));
        Check("the helper's answer is read", r.freed == 2 && r.stuck.Count == 1 && r.unread == "");
        Check("an error of the helper is not \"nothing blocked\"", Ellis.Setup.Uninstaller.Released(Obj("""{"error":"x"}""")).unread == "x");
        Check("a declined prompt is called that", Ellis.Setup.Uninstaller.UndoText(Obj("""{"rc":1223}""")).Contains("permission was not given"));
        foreach (var bad in new[] { """{"rc":1}""", """{"rc":-1}""", """{"error":"x"}""" })
            Check("a failed undo is not called a declined prompt " + bad, Ellis.Setup.Uninstaller.UndoText(Obj(bad)) is { } u && u.StartsWith("Not undone") && !u.Contains("permission"));
    }

    /// <summary>"Start with Windows" unticked in Setup: the box shows what Ellis itself goes by, and Ellis is told.</summary>
    static void StartChoice()
    {
        var data = Environment.GetEnvironmentVariable("ELLIS_DATA_DIR"); var note = Path.Combine(data, "start-with-windows.off");
        var settings = Path.Combine(data, "settings.json");
        Directory.CreateDirectory(data);
        Check("no settings yet: Ellis does not start with Windows", !Ellis.Setup.Inst.SavedStart());
        foreach (var bad in new[] { "x", "[]", "{}", """{"start_with_windows":"yes"}""", """{"start_with_windows":false}""" })
        {
            File.WriteAllText(settings, bad);
            Check("these settings do not say it starts with Windows: " + bad, !Ellis.Setup.Inst.SavedStart());
        }
        File.WriteAllText(settings, """{"start_with_windows":true}""");
        Check("Setup's box shows the setting Ellis goes by", Ellis.Setup.Inst.SavedStart());
        Ellis.Setup.Inst.NoteStartOff();
        Check("unticked in Setup: Ellis is told", File.Exists(note));
        Check("... and Setup opened again shows it unticked", !Ellis.Setup.Inst.SavedStart());
        File.Delete(note); File.Delete(settings);
    }

    static void InstallFolder(string scratch)
    {
        var real = Path.Combine(scratch, "real"); var link = Path.Combine(scratch, "link");
        Directory.CreateDirectory(real);
        using (var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{real}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })) p.WaitForExit();
        Check("an empty folder is fine to install in", Ellis.Setup.Inst.InstallDirProblem(real) == null, Ellis.Setup.Inst.InstallDirProblem(real));
        Check("a link is not (the uninstaller would refuse it)", Directory.Exists(link) && Ellis.Setup.Inst.InstallDirProblem(link)?.Contains("link") == true);
        Directory.Delete(link);
    }

    static void Unpack(string root)
    {
        Directory.CreateDirectory(root);
        var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true))
            for (int i = 0; i < 60; i++)
                using (var w = new StreamWriter(z.CreateEntry("app/f" + i + ".txt").Open())) w.Write(new string('x', 200 + i));
        var bytes = ms.ToArray();
        var list = new JsonObject();
        for (int i = 0; i < 60; i++) list["app/f" + i + ".txt"] = 200 + i;
        EngineInfo Info(byte[] zip) => new(new JsonObject { ["sha256"] = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(zip)).ToLowerInvariant(), ["files"] = list.DeepClone(), ["own"] = new JsonObject { ["f0.txt"] = "ab" } }.ToJsonString());
        var info = Info(bytes);
        int opened = 0;
        Stream Zip() { Interlocked.Increment(ref opened); return new MemoryStream(bytes); }
        int bad = 0;
        for (int round = 0; round < 15; round++)
        {
            var dir = Path.Combine(root, "r" + round);
            using var go = new ManualResetEventSlim();
            var ts = Enumerable.Range(0, 2).Select(_ => new Thread(() =>
            {
                go.Wait();
                try
                {
                    var d = EngineClient.UnpackTo(info, Zip, dir);
                    // as a started engine does: hold a file open, then look whether everything is still there
                    using var hold = new FileStream(Path.Combine(d, "app", "f0.txt"), FileMode.Open, FileAccess.Read, FileShare.Read);
                    Thread.Sleep(40);
                    if (Directory.GetFiles(Path.Combine(d, "app")).Length != 60) Interlocked.Increment(ref bad);
                }
                catch (Exception) { Interlocked.Increment(ref bad); }
            })).ToList();
            ts.ForEach(t => t.Start());
            go.Set();
            ts.ForEach(t => t.Join());
        }
        Check("two starts at once both get a whole engine folder", bad == 0, bad);
        Check("... and only one of them opens the package", opened == 15, opened);
        Check("the engine's own text files are passed on as they are listed", info.OwnText == """{"f0.txt":"ab"}""", info.OwnText);

        var one = EngineClient.UnpackTo(info, Zip, Path.Combine(root, "r0"));
        File.Delete(Path.Combine(one, "app", "f7.txt"));
        File.WriteAllText(Path.Combine(one, "app", "f8.txt"), "");
        var half = Path.Combine(root, "r0", "engine-" + info.Hash[..12] + ".part-99999");
        Directory.CreateDirectory(Path.Combine(half, "app")); File.WriteAllText(Path.Combine(half, "app", "x"), "left by a start that ended early");
        EngineClient.UnpackTo(info, Zip, Path.Combine(root, "r0"));
        Check("a missing engine file is put back", File.Exists(Path.Combine(one, "app", "f7.txt")));
        Check("a cut-off engine file is put back", new FileInfo(Path.Combine(one, "app", "f8.txt")).Length == 208);
        Check("the half-made folder of a start that ended early is cleared away", !Directory.Exists(half));
        const long M = 1024 * 1024;
        Check("Setup asks for room for the engine as well", !Ellis.Setup.Installer.Room(150 * M, 80 * M, 76 * M) && Ellis.Setup.Installer.Room(180 * M, 80 * M, 76 * M));
        Check("... only once per drive, and not when Windows does not say", Ellis.Setup.Installer.Room(100 * M, 80 * M, 0) && Ellis.Setup.Installer.Room(0, 80 * M, 76 * M));
        bool refused = false;
        try { EngineClient.UnpackTo(info, () => new MemoryStream(new byte[5]), Path.Combine(root, "other")); } catch (InvalidOperationException) { refused = true; }
        Check("a package that is not the one in the list is not unpacked", refused && !Directory.Exists(Path.Combine(root, "other", "engine-" + info.Hash[..12])));
    }

    static void Relaunch(string folder)
    {
        Directory.CreateDirectory(folder);
        Check("a failed install with nothing installed starts nothing", !Ellis.Setup.SetupMain.ShouldLaunch(false, folder));
        File.WriteAllText(Path.Combine(folder, "Ellis.exe"), "not a program");
        Check("a failed update starts the version that is there", Ellis.Setup.SetupMain.ShouldLaunch(false, folder));
        Check("a finished update starts Ellis", Ellis.Setup.SetupMain.ShouldLaunch(true, folder));
    }

    /// <summary>An engine that ends by itself is started again in the same window.</summary>
    static Process ComesBack(Process engine, EngineClient client, Ellis.MainWindow w, Panel cards)
    {
        var info = engine.StartInfo;
        Process next = null;
        int starts = 0; bool asked = false;
        client.Starter = watching =>
        {
            starts++; asked = watching;
            next = Process.Start(info);
            next.StandardInput.AutoFlush = true;
            typeof(EngineClient).GetField("_proc", Any).SetValue(client, next);
            typeof(EngineClient).GetField("_in", Any).SetValue(client, next.StandardInput);
            var mine = next;
            new Thread(() => typeof(EngineClient).GetMethod("ReadLoop", Any).Invoke(client, new object[] { mine })) { IsBackground = true }.Start();
        };
        int before = cards.Children.Count;
        Comeback.Waits = new[] { TimeSpan.FromSeconds(1.5), TimeSpan.FromSeconds(0.2), TimeSpan.FromSeconds(0.2) };
        S.HandleEvent(Obj("""{"type":"scan_start","label":"Quick scan","kind":"quick","total":10}"""));
        engine.Kill(); engine.WaitForExit();
        Pump(900);
        Check("while a new engine is on its way, protection is off and says why", S.Protection() is var (state, why) && state == "off" && why[0].Contains("starting it again") && starts == 0, S.Protection().state);
        for (int i = 0; i < 40 && S.EngineGone; i++) Pump(200);
        Pump(300);
        Check("an engine that ended is started again", starts == 1 && asked && !S.EngineGone && S.Protection().state == "protected", starts + " " + S.Protection().state);
        string said = cards.Children.Count > before ? Said(cards.Children[^1]) : "";
        Check("... the window says so, and that the scan ended", said.Contains("started it again") && said.Contains("Nothing was being watched") && said.Contains("start it again") && !S.Scanning, said);
        var heard = S.LastOkAt;
        Pump(1600);
        Check("... and the new one is listened to", S.LastOkAt > heard);
        Check("one that does not stay is left after three times in ten minutes", Comeback.Next(1, DateTime.UtcNow) != null && Comeback.Next(1, DateTime.UtcNow) != null && Comeback.Next(1, DateTime.UtcNow) == null);
        Check("... and is tried again later", Comeback.Next(1, DateTime.UtcNow.AddMinutes(11)) != null);
        Check("none is started beside another Ellis", Comeback.Next(Comeback.OtherEllis, DateTime.UtcNow.AddMinutes(30)) == null);
        while (cards.Children.Count > before) cards.Children.RemoveAt(cards.Children.Count - 1);
        return next;

        static string Said(DependencyObject d)
        {
            var s = d is TextBlock t ? t.Text : "";
            foreach (var c in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>()) s += Said(c);
            return s;
        }
    }

    static void EngineCrash(Process engine, EngineClient client)
    {
        S.State["realtime_on"] = true;
        Check("protection shows as on before", S.Protection().state == "protected", S.Protection().state);
        var w = new Ellis.MainWindow(true);
        object View(string k) => typeof(Ellis.MainWindow).GetMethod("ViewFor", Any).Invoke(w, new object[] { k });
        void Side() => typeof(Ellis.MainWindow).GetMethod("RenderSide", Any).Invoke(w, null);

        // an engine that takes its time: there is an icon from the start, and after a while a word about it
        S.State = null;
        _ = client.Call("slow", 2.0);
        typeof(Ellis.MainWindow).GetField("FirstAnswerMs", Any)?.SetValue(null, 700);
        w.Boot();
        Check("the tray icon does not wait for the engine", Field(w, "_ni") != null);
        Pump(1300);
        var cards = (Panel)Field(w, "_notices");
        Check("an engine that does not answer is told about", S.Lost && cards.Children.Count == 1, cards.Children.Count);
        Pump(2500);
        Check("... until it answers", !S.Lost && S.State != null && cards.Children.Count == 0, cards.Children.Count);

        w.Notice("warning", "Something else changed a file of Ellis's own.", false);
        w.Notice("info", "Nothing much.", false);

        S.State["layers"] = JsonNode.Parse("""[{"name":"Files","state":"on"},{"name":"Later","state":"planned"}]""");
        var rt = (RealtimeView)View("realtime");
        typeof(Store).GetMethod("ContactLost", Any)?.Invoke(S, null);
        rt.Render(new HashSet<string> { "realtime" }); Side();
        Check("without contact the sidebar does not say protection is on", !Text(w, "_watch").Contains("protection on"), Text(w, "_watch"));
        Check("... nor does the Real-time page", Text(rt, "_switchLabel") == "Unknown", Text(rt, "_switchLabel"));
        S.Heard();
        rt.Render(new HashSet<string> { "realtime" }); Side();
        Check("with contact they do again", Text(w, "_watch").Contains("protection on") && Text(rt, "_switchLabel") == "On", Text(w, "_watch"));

        engine = ComesBack(engine, client, w, cards);
        S.State["layers"] = JsonNode.Parse("""[{"name":"Files","state":"on"},{"name":"Later","state":"planned"}]""");
        var check = View("check"); var scan = View("scan");
        S.Gate = Obj("""{"ok":true,"mode":"block","realtime_on":true,"held":[],"locked":[],"allowed":[]}""");
        S.HandleEvent(Obj("""{"type":"scan_start","label":"Threat scan","kind":"threat","total":100}"""));
        S.HandleEvent(Obj("""{"type":"scan_progress","done":40,"total":100,"path":"C:\\x"}"""));
        S.BeginCheck(true);
        Pump(300);
        Comeback.Waits = Array.Empty<TimeSpan>();               // it ended too often by now
        engine.Kill();
        engine.WaitForExit();
        Pump(3000);
        Side();
        Check("a check the engine did not finish does not say all is well", Text(check, "_status").Contains("did not finish"), Text(check, "_status"));
        Check("nor does a scan", !S.Scanning && Text(scan, "_status").Contains("did not finish"), Text(scan, "_status"));
        var sv = Field(scan, "_sv");
        Check("nor does its animation", Text(sv, "_title").Contains("did not finish") && Text(sv, "_summary").StartsWith("The scan did not finish"), Text(sv, "_title") + " / " + Text(sv, "_summary"));
        rt.Render(new HashSet<string> { "realtime" });
        Check("the layers are shown as off", J.Str(J.Arr(S.State, "layers")[0], "state") == "off" && J.Str(J.Arr(S.State, "layers")[1], "state") == "planned");
        Check("Gatekeeper is not shown as running", !J.Bool(S.Gate, "realtime_on"));
        Pump(7000);
        Check("a warning stays until it is dismissed, a remark does not", cards.Children.Count == 2, cards.Children.Count);     // the warning, and the engine's end
        Check("after the engine stops, protection is off", S.Protection().state == "off", S.Protection().state);
        Check("the sidebar says so", Text(w, "_watch").Contains("protection off"), Text(w, "_watch"));
        Check("closing the window closes Ellis", !J.Bool(S.State, "realtime_on"));
    }
}
