// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
// Setup and the uninstaller, started by "dotnet UnitTests.dll <python.exe> <fake_engine.py> <scratch folder> setup"
// (tests/test_deep_setup_more.py). Everything stays in the scratch folder: shortcuts go to its sandbox, no window is
// shown, nothing is written to the registry and no Ellis is started. The "programs" are small text files.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows.Controls;
using Ellis.Setup;

static class SetupTests
{
    const BindingFlags Any = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static;
    static Action<string, bool, object> Check;
    static string _scratch;

    public static void Run(string scratch, Action<string, bool, object> check)
    {
        _scratch = scratch;
        Check = (what, ok, got) => check(what, ok, got);
        foreach (var t in new Action[] { Shortcuts, OtherFolder, Versions, StartMenuChoice, FailedInstall, FinishNotes, LostProgram, TwoClicks, ClosedAtTheEnd, Data })
            try { t(); } catch (Exception e) { Check("the test " + t.Method.Name + " ran to the end", false, (e as TargetInvocationException)?.InnerException ?? e); }
    }

    static string Put(string text, params string[] parts)
    {
        var p = Path.Combine(parts);
        Directory.CreateDirectory(Path.GetDirectoryName(p));
        File.WriteAllText(p, text);
        return p;
    }
    static string Install(string folder, string version)
    {
        Put("stand-in, not a program", folder, "Ellis.exe");
        Put("# Ellis " + version + " - files written by Setup.\nEllis.exe\n", folder, "installed-files.txt");
        return folder;
    }
    static void Junction(string link, string to)
    {
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{to}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true });
        p.WaitForExit();
    }
    static object Call(Type t, string name, Type[] types, params object[] args) =>
        (t.GetMethod(name, Any, types) ?? throw new MissingMethodException(t.Name, name)).Invoke(null, args);
    static object Get(object o, string name) =>
        o.GetType().GetField(name, Any) is { } f ? f.GetValue(o) : (o.GetType().GetProperty(name, Any) ?? throw new MissingFieldException(o.GetType().Name, name)).GetValue(o);
    static void Set(object o, string name, object v)
    {
        if (o.GetType().GetField(name, Any) is { } f) f.SetValue(o, v);
        else (o.GetType().GetProperty(name, Any) ?? throw new MissingFieldException(o.GetType().Name, name)).SetValue(o, v);
    }
    static void GoTo(SetupWindow w, string page) => w.GetType().GetMethod("Show", Any, new[] { typeof(string) }).Invoke(w, new object[] { page });
    static string TextOf(object e) => e switch
    {
        TextBlock t => t.Text, Border b => TextOf(b.Child), Panel p => string.Join(" ", p.Children.Cast<object>().Select(TextOf)), _ => "",
    };

    static string Target(string lnk) => (string)Call(typeof(Inst), "ShortcutTarget", new[] { typeof(string) }, lnk);

    static void Shortcuts()
    {
        foreach (var name in new[] { "plain", "Łukasz Иван 日本" })
        {
            var f = Install(Path.Combine(_scratch, "lnk", name, "Ellis"), "1.0.0");
            var lnk = Path.Combine(_scratch, "lnk", name, "Start", "Ellis.lnk");
            // Setup works on a background thread
            bool ok = Task.Run(() => Inst.CreateShortcuts(f, new[] { lnk })).Result;
            Check("a shortcut is made for a folder named " + name, ok && File.Exists(lnk), null);
            Check("... and leads to Ellis.exe there", string.Equals(Target(lnk), Path.Combine(f, "Ellis.exe"), StringComparison.OrdinalIgnoreCase), Target(lnk));
            Inst.RemoveShortcutsIfOurs(Path.Combine(_scratch, "lnk", "someone else"), new[] { lnk });
            Check("... another folder's uninstaller leaves it", File.Exists(lnk), null);
            Inst.RemoveShortcutsIfOurs(f, new[] { lnk });
            Check("... its own takes it away", !File.Exists(lnk), null);
        }
        var g = Install(Path.Combine(_scratch, "lnk", "two", "Ellis"), "1.0.0");
        var blocked = Path.Combine(Put("a file, not a folder", _scratch, "lnk", "two", "file"), "Ellis.lnk");
        var fine = Path.Combine(_scratch, "lnk", "two", "Desktop", "Ellis.lnk");
        bool all = Inst.CreateShortcuts(g, new[] { blocked, fine });
        Check("a shortcut that fails is told, and does not stop the next one", !all && File.Exists(fine), null);
    }

    static string Other(string folder, string location) =>
        (string)Call(typeof(Inst), "OtherInstall", new[] { typeof(string), typeof(string) }, folder, location);

    static void OtherFolder()
    {
        var a = Install(Path.Combine(_scratch, "move", "A", "Ellis"), "1.0.0");
        var b = Install(Path.Combine(_scratch, "move", "B", "Ellis"), "1.0.0");
        Check("an install in another folder is noticed", Other(b, a) == a, null);
        Check("... the same folder is not another one", Other(a, a.ToUpperInvariant() + "\\") == null, null);
        Check("... nor one with no Ellis in it", Other(a, _scratch) == null && Other(a, Path.Combine(_scratch, "gone")) == null, null);
        Check("... nor a folder inside the other", Other(Path.Combine(a, "x"), a) == null, null);
        Check("... nor an entry without a folder", Other(a, null) == null && Other(a, "") == null, null);
        var link = Path.Combine(_scratch, "move", "L");
        Junction(link, Path.Combine(_scratch, "move", "A"));
        Check("... nor the same folder under another name", File.Exists(Path.Combine(link, "Ellis", "Ellis.exe")) && Other(a, Path.Combine(link, "Ellis")) == null, null);
        Check("... and the look at it leaves no file behind", Directory.GetFiles(a).Length == 2, Directory.GetFiles(a).Length);
        Directory.Delete(link);

        Put("mine", a, "my notes.txt");
        var data = Put("{}", Inst.DataDirPath, "settings.json");
        Inst.CreateShortcuts(a, new[] { Inst.StartMenuLnk(), Inst.DesktopLnk() });
        bool gone = (bool)Call(typeof(Installer), "RemoveOther", new[] { typeof(string) }, a);
        Check("the earlier copy goes, with its shortcuts", gone && !File.Exists(Path.Combine(a, "Ellis.exe")) && !File.Exists(Inst.StartMenuLnk()) && !File.Exists(Inst.DesktopLnk()), null);
        Check("... what is not Ellis's stays, and so does the data", File.Exists(Path.Combine(a, "my notes.txt")) && File.Exists(data), null);
        Check("... and the new copy", File.Exists(Path.Combine(b, "Ellis.exe")), null);
        File.Delete(data);
    }

    static void Versions()
    {
        string Mode(string v) => CheckResult.For(Install(Path.Combine(_scratch, "ver", v, "Ellis"), v), 1000).Mode;
        Check("a newer Ellis is not \"upgraded\" to an older one", Mode("99.0.1") == "downgrade", Mode("99.0.1"));
        Check("an older one is", Mode("1.0.10") == "upgrade", Mode("1.0.10"));
        foreach (var (v, want) in new[] { ("5.0.0", "Topaz 5.0"), ("5.1.0", "Topaz 5.1"), ("5.1.2", "Topaz 5.1.2"), ("6.0.0", "Sapphire 6.0"), ("1.8.14", "1.8.14"), ("99.0.1", "99.0.1"), ("?", "?"), ("", "") })
            Check("a version is called by its name: " + v, Inst.Called(v) == want, Inst.Called(v));
        Check("the same one is repaired", Mode(Inst.Version) == "repair", Mode(Inst.Version));
        var f = Path.Combine(_scratch, "ver", "unknown");
        Put("stand-in", f, "Ellis.exe");
        Check("one of unknown version is upgraded", CheckResult.For(f, 1000).Mode == "upgrade", null);

        var w = new SetupWindow(new Installer());
        Set(w, "_check", CheckResult.For(Path.Combine(_scratch, "ver", "99.0.1", "Ellis"), 1000));
        w.GetType().GetMethod("RenderCheck", Any).Invoke(w, null);
        var said = TextOf(Get(w, "_dirMsg"));
        Check("the location page says so", said.Contains("99.0.1") && said.Contains("older " + Inst.Called(Inst.Version)) && !said.Contains("upgrade"), said);
        foreach (var page in new[] { "options", "finish" }) w.GetType().GetMethod("Show", Any, new[] { typeof(string) }).Invoke(w, new object[] { page });    // every mode has its button text
        w.Close();
    }

    static void StartMenuChoice()
    {
        var f = Install(Inst.DefaultInstallDir(), "1.0.0");
        Check("a Start menu shortcut the user took away is not ticked again", !SetupInfo.Read(new Installer()).StartMenu, null);
        Inst.CreateShortcuts(f, new[] { Inst.StartMenuLnk() });
        Check("one that is there is", SetupInfo.Read(new Installer()).StartMenu, null);
        File.Delete(Inst.StartMenuLnk());
        Directory.Delete(f, true);
        Check("a first install offers it", SetupInfo.Read(new Installer()).StartMenu, null);
    }

    static void FailedInstall()
    {
        var f = Install(Path.Combine(_scratch, "fail", "Ellis"), "1.0.0");
        var started = new List<string>();
        (SetupWindow, string) Failed(string folder, string closed, bool starts, bool placed = false)
        {
            var inst = new Installer();
            var w = new SetupWindow(inst);
            Set(w, "_installedTo", folder);
            Set(w, "_closedIn", closed);
            Set(w, "_launch", new Func<string, bool>(x => { started.Add(x); return starts; }));
            Set(inst, "Placed", placed);
            started.Clear();
            w.GetType().GetMethod("Fail", Any).Invoke(w, new object[] { "The disk is full." });
            return (w, TextOf(((ContentControl)Get(w, "Page")).Content));
        }
        var (w1, t1) = Failed(f, f, true);
        Check("after a failed update the Ellis that was closed is started again", started.SequenceEqual(new[] { f }), started.Count);
        Check("... and the page says what is true", t1.Contains("started it again") && !t1.Contains("was not installed"), t1);
        w1.Close();
        Check("... once, also when the window closes", started.Count == 1, started.Count);
        var (w2, t2) = Failed(f, f, false);
        Check("one that can't be started is told, not hidden", t2.Contains("nothing is being watched") && !t2.Contains("started it again"), t2);
        var (w3, t3) = Failed(f, null, true);
        Check("one that was not running is not started", started.Count == 0 && t3.Contains("still there"), t3);
        var none = Path.Combine(_scratch, "fail", "none");
        var (w4, t4) = Failed(none, null, true);
        Check("a failed first install starts nothing", started.Count == 0 && t4.Contains("Ellis was not installed."), t4);
        var (w5, t5) = Failed(f, f, true, placed: true);
        Check("a new version that is in place already is not called unchanged", t5.Contains("new program files are in place") && !t5.Contains("Nothing was changed"), t5);
        foreach (var w in new[] { w2, w3, w4, w5 }) w.Close();

        // closed in the wizard, then Setup cancelled
        var c = new SetupWindow(new Installer());
        Set(c, "_closedIn", f);
        Set(c, "_launch", new Func<string, bool>(x => { started.Add(x); return true; }));
        started.Clear();
        c.Close();
        Check("a cancelled Setup starts the Ellis it closed", started.SequenceEqual(new[] { f }), started.Count);
    }

    static void FinishNotes()
    {
        var inst = new Installer();
        var w = new SetupWindow(inst);
        var p = (Progress)Get(inst, "_p");
        ((List<string>)Get(p, "Notes")).Add("A shortcut could not be made. You can start Ellis from X.");
        p.State = "done";
        w.GetType().GetMethod("Poll", Any).Invoke(w, null);
        var said = TextOf(((System.Collections.IDictionary)Get(w, "_views"))["finish"]);
        Check("the last page says what did not work", said.Contains("A shortcut could not be made"), said);
        w.Close();
    }

    /// <summary>The new Ellis.exe can disappear between copying and swapping: another antivirus may take it.</summary>
    static void LostProgram()
    {
        var f = Install(Path.Combine(_scratch, "lost", "Ellis"), "1.0.0");
        var staging = Path.Combine(f, ".setup-staging");
        string Swap() { try { Installer.SwapIn(f, staging); return ""; } catch (Exception e) { return e.Message; } }
        Directory.CreateDirectory(staging);
        var said = Swap();
        Check("a new Ellis.exe that is gone again fails the install", said.Contains("disappeared"), said);
        Check("... and the old one stays", File.Exists(Path.Combine(f, "Ellis.exe")) && File.Exists(Path.Combine(f, "installed-files.txt")) && !Directory.Exists(Path.Combine(f, ".setup-old")), null);
        Put("new", staging, "Ellis.exe");
        said = Swap();
        Check("... one that is there takes its place", said == "" && File.ReadAllText(Path.Combine(f, "Ellis.exe")) == "new", said);

        var inst = new Installer(Put("new", _scratch, "lost", "payload"));
        ((Progress)Get(inst, "_p")).State = "running";
        Check("an install that runs already is not started twice", !inst.Run(f, register: false) && !inst.Placed && inst.Snapshot().State == "running", inst.Snapshot().State);
    }

    static void TwoClicks()
    {
        // the program file is missing on purpose, so each install that starts stops at once
        var w = new SetupWindow(new Installer(Path.Combine(_scratch, "twice", "missing")));
        ((TextBox)Get(w, "_dir")).Text = Path.Combine(_scratch, "sandbox", "twice", "Ellis");
        ((CheckBox)Get(w, "_accept")).IsChecked = true;
        void Do(string name, params object[] args) => w.GetType().GetMethod(name, Any).Invoke(w, args);
        int Starts() { using var r = new StreamReader(new FileStream(Inst.LogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)); return r.ReadToEnd().Split("install to").Length - 1; }
        var temp = Directory.CreateDirectory(Path.Combine(_scratch, "twice", "temp")).FullName;
        foreach (var n in new[] { "TMP", "TEMP" }) Environment.SetEnvironmentVariable(n, temp);      // where Setup's log goes
        Inst.SetLog("two-clicks.log");
        Inst.Log("two clicks");
        var loaded = typeof(Rules).GetProperty("Loaded");           // the rules are packed only into a release build
        bool was = Rules.Loaded;
        loaded.SetValue(null, true);
        GoTo(w, "options");
        Do("OnNext"); Do("OnNext");
        for (int i = 0; i < 100 && (string)Get(w, "_page") != "error"; i++) Program.Pump(50);
        Program.Pump(300);
        loaded.SetValue(null, was);
        Check("a double click on Install starts one install", Starts() == 1, Starts());
        Check("... which is told when it fails", (string)Get(w, "_page") == "error", Get(w, "_page"));
        w.Close();
    }

    static void ClosedAtTheEnd()
    {
        var f = Install(Path.Combine(_scratch, "end", "Ellis"), "1.0.0");
        var started = new List<string>();
        TextBlock Asked(SetupWindow w) => (TextBlock)typeof(WizardShell).GetField("_askText", Any).GetValue(w);
        SetupWindow Finished(string closed, bool open = true)
        {
            var inst = new Installer();
            var w = new SetupWindow(inst);
            ((Progress)Get(inst, "_p")).State = "done";
            Set(inst, "Placed", true);
            Set(w, "_installedTo", f);
            Set(w, "_closedIn", closed);
            Set(w, "_launch", new Func<string, bool>(x => { started.Add(x); return true; }));
            ((CheckBox)Get(w, "_oLaunch")).IsChecked = open;
            GoTo(w, "finish");
            started.Clear();
            return w;
        }
        var moved = Path.Combine(_scratch, "end", "earlier folder");
        var w1 = Finished(moved);
        bool closedNow = false;
        w1.Closed += (_, _) => closedNow = true;
        w1.GetType().GetMethod("OnCancel", Any).Invoke(w1, null);
        Check("Esc on the last page closes Setup and asks nothing", closedNow, Asked(w1).Text);
        Check("... and the Ellis it closed runs again, from the new folder", started.SequenceEqual(new[] { f }), string.Join(", ", started));
        if (!closedNow) w1.Close();
        Finished(moved, open: false).Close();
        Check("... not when the user took the tick away", started.Count == 0, started.Count);
        Finished(null).Close();
        Check("... nor when none was running", started.Count == 0, started.Count);
        var w4 = Finished(moved);
        Set(w4, "_finished", true);
        w4.Close();
        Check("... nor a second time after Finish", started.Count == 0, started.Count);
        var w5 = Finished(null);
        w5.GetType().GetMethod("Ask", Any).Invoke(w5, new object[] { "Cancel setup?", "Cancel setup", new Action(() => { }), "Keep going" });
        GoTo(w5, "finish");
        Check("a question about an earlier page does not stay on the next one", Asked(w5).Visibility != System.Windows.Visibility.Visible, null);
        w5.Close();
    }

    static void Data()
    {
        var data = Inst.DataDirPath;
        var f = Path.Combine(_scratch, "sandbox", "Un", "Ellis");
        (string, string) Remove(bool quarantine = false)
        {
            Install(f, "1.0.0");
            var un = new Uninstaller(f);
            Check("the uninstall finishes", un.Run(deleteData: true, deleteQuarantine: quarantine), un.Snapshot().Error);
            var s = un.Snapshot();
            return (string.Join(" | ", s.Summary.Select(x => x.Item1 + ": " + x.Item2)), s.Tasks.Single(t => t.Key == "data").State);
        }
        // without an engine the uninstaller can't ask about Gatekeeper, and then keeps its list if there is one
        void Fresh() { if (Inst.IsLinkOrJunction(data)) Directory.Delete(data); else if (Directory.Exists(data)) Directory.Delete(data, true); Directory.CreateDirectory(data); Put("{}", data, "settings.json"); }

        Fresh();
        Directory.CreateDirectory(Path.Combine(data, "Quarantine"));
        var (said, state) = Remove();
        Check("an empty Quarantine folder goes with the data", !Directory.Exists(data) && state == "ok", state);
        Check("... and the summary says Deleted, with no exception", said.Contains("Your data: Deleted.") && !said.Contains("except"), said);

        Fresh();
        Put("x", data, "Quarantine", "q1", "payload.bin");
        (said, state) = Remove();
        Check("quarantined files the user did not tick stay", File.Exists(Path.Combine(data, "Quarantine", "q1", "payload.bin")) && !File.Exists(Path.Combine(data, "settings.json")), null);
        Check("... and are named", said.Contains("except what is left in " + data + ": Quarantine.") && said.Contains("Quarantine: Kept, 1 file(s)"), said);

        var real = Path.Combine(_scratch, "elsewhere");
        Directory.Delete(data, true);
        Put("{}", real, "settings.json");
        Junction(data, real);
        (said, state) = Remove();
        Check("a data folder that is a link is left alone", File.Exists(Path.Combine(real, "settings.json")) && Inst.IsLinkOrJunction(data), null);
        Check("... and not called deleted", state == "bad" && said.Contains("Not deleted: ") && said.Contains("is a link") && !said.Contains("Your data: Deleted"), state + " / " + said);

        Fresh();
        Junction(Path.Combine(data, "Quarantine"), real);
        (said, state) = Remove(quarantine: true);
        Check("a Quarantine folder that is a link: what it leads to is told to be there still", File.Exists(Path.Combine(real, "settings.json")) && state == "bad" && said.Contains("Not deleted: Quarantine was a link") && said.Contains(real), state + " / " + said);
    }
}
