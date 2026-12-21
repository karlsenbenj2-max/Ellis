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
    const BindingFlags Any = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static;
    static int _failed;
    static Store S => Store.I;

    static void Check(string what, bool ok, object got = null)
    {
        if (!ok) _failed++;
        Console.WriteLine((ok ? "PASS  " : "FAIL  ") + what + (ok || got == null ? "" : "   got: " + got));
    }
    static object Field(object o, string name) => o.GetType().GetField(name, Any).GetValue(o);
    static string Text(object o, string name) => ((TextBlock)Field(o, name)).Text;
    static JsonObject Obj(string s) => (JsonObject)JsonNode.Parse(s);
    static void Pump(int ms)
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
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
        var ellis = typeof(Store).Assembly;
        typeof(Application).GetField("_resourceAssembly", Any).SetValue(null, ellis);
        typeof(System.Windows.Navigation.BaseUriHelper).GetProperty("ResourceAssembly", Any).SetValue(null, ellis);
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("/Ellis;component/Themes/Styles.xaml", UriKind.Relative) });
        Theme.Apply("modern");
        app.DispatcherUnhandledException += (_, e) => { Check("no unhandled error", false, e.Exception); e.Handled = true; };

        // Akari's pictures are made by the release build; a blank one stands in for them here
        var blank = System.Windows.Media.Imaging.BitmapSource.Create(1, 1, 96, 96, System.Windows.Media.PixelFormats.Bgra32, null, new byte[4], 4);
        blank.Freeze();
        typeof(Ellis.Controls.Akari).GetField("_still", Any).SetValue(null, blank);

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
            Ids();
            HalfPair();
            Dialog(client);
            SecondStart();
            Unpack(Path.Combine(scratch, "unpack"));
            Relaunch(Path.Combine(scratch, "inst"));
            EngineCrash(engine);
        }
        catch (Exception e) { Check("the tests ran to the end", false, e); }
        finally { try { engine.Kill(); } catch { } }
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

    static void Unpack(string root)
    {
        Directory.CreateDirectory(root);
        var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true))
            for (int i = 0; i < 60; i++)
                using (var w = new StreamWriter(z.CreateEntry("app/f" + i + ".txt").Open())) w.Write(new string('x', 200 + i));
        var bytes = ms.ToArray();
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
                    var d = EngineClient.UnpackTo(new MemoryStream(bytes), "abc", dir);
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

        var one = EngineClient.UnpackTo(new MemoryStream(bytes), "abc", Path.Combine(root, "r0"));
        File.Delete(Path.Combine(one, "app", "f7.txt"));
        File.WriteAllText(Path.Combine(one, "app", "f8.txt"), "");
        EngineClient.UnpackTo(new MemoryStream(bytes), "abc", Path.Combine(root, "r0"));
        Check("a missing engine file is put back", File.Exists(Path.Combine(one, "app", "f7.txt")));
        Check("a cut-off engine file is put back", new FileInfo(Path.Combine(one, "app", "f8.txt")).Length == 208);
    }

    static void Relaunch(string folder)
    {
        Directory.CreateDirectory(folder);
        Check("a failed install with nothing installed starts nothing", !Ellis.Setup.SetupMain.ShouldLaunch(false, folder));
        File.WriteAllText(Path.Combine(folder, "Ellis.exe"), "not a program");
        Check("a failed update starts the version that is there", Ellis.Setup.SetupMain.ShouldLaunch(false, folder));
        Check("a finished update starts Ellis", Ellis.Setup.SetupMain.ShouldLaunch(true, folder));
    }

    static void EngineCrash(Process engine)
    {
        S.State["realtime_on"] = true;
        Check("protection shows as on before", S.Protection().state == "protected", S.Protection().state);
        var w = new Ellis.MainWindow(true);
        w.Boot();
        Pump(1500);
        engine.Kill();
        engine.WaitForExit();
        Pump(3000);
        typeof(Ellis.MainWindow).GetMethod("RenderSide", Any).Invoke(w, null);
        Check("after the engine stops, protection is off", S.Protection().state == "off", S.Protection().state);
        Check("the sidebar says so", Text(w, "_watch").Contains("OFF"), Text(w, "_watch"));
        Check("closing the window closes Ellis", !J.Bool(S.State, "realtime_on"));
    }
}
