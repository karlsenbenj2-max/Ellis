// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
using System.Windows;

namespace Ellis;

/// <summary>
/// Start-up: one Ellis per user (the same mutex and "show window" event names as the web version, so the two never
/// run at once against the same data). A second start hands its "--scan" paths over the same way app.py did (a
/// JSON file in %LOCALAPPDATA%\Ellis\scan-requests) and asks the running Ellis to show itself.
/// </summary>
public partial class App : Application
{
    const string MutexName = @"Local\Ellis.SingleInstance";
    const string ShowEventName = @"Local\Ellis.ShowWindow";
    const string WindowName = @"Local\Ellis.Window";

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += (_, ex) => { if (!Core.DrawingWatch.Heard(ex.Exception)) LogUi("unhandled", ex.Exception); ex.Handled = true; };
        var args = e.Args;
        // Ellis.exe is also its own Setup (as Ellis-Setup-<version>.exe, or with --setup) and uninstaller (--uninstall)
        if (Setup.SetupMain.IsUninstall(args) || Setup.SetupMain.IsSetup(args))
        {
            var mode = ShutdownMode;
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            int rc;
            try { rc = Setup.SetupMain.IsUninstall(args) ? Setup.SetupMain.RunUninstall(this, args) : Setup.SetupMain.RunSetup(this, args); }
            catch (Exception ex) { LogUi("setup", ex); Setup.Inst.Log("crashed:", ex.ToString()); rc = 1; }
            Shutdown(rc);
            return;
        }
        bool tray = args.Contains("--tray");
        var scan = new List<string>();
        int si = Array.IndexOf(args, "--scan");
        if (si >= 0) scan.AddRange(args.Skip(si + 1));
        else scan.AddRange(args.Where(a => !a.StartsWith("--")));         // Explorer's verb passes the path after the exe
        try { Directory.CreateDirectory(DataDir.Path); } catch { }
        if (scan.Count > 0) QueueScanRequest(scan);

        // One window at a time. The engine makes its own mutex only once it has loaded, so several Ellis started together
        // (Explorer starts one for each selected file) each opened a window, and all but one then said "already running".
        var suffix = DataDir.InstanceSuffix;
        var other = Other.None;
        while (other == Other.None && !TakeWindow(WindowName + suffix))
            other = HandOver(WindowName + suffix, ShowEventName + suffix, tray, 10000, 60000);
        // The engine owns the real mutex (the web version has one too); this only looks whether another Ellis holds it.
        if (other == Other.None) other = HandOver(MutexName + suffix, ShowEventName + suffix, tray, 10000);
        if (other != Other.None)
        {
            if (other == Other.Silent && !tray)
                MessageBox.Show("Ellis is already running, but it does not answer.\n\nOpen it from its icon near the clock. If that does not work, sign out of Windows and in again, or end Ellis in Task Manager, and then start it again.",
                                "Ellis", MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(0);
            return;
        }

        OneClick.Watch();
        Theme.ApplySaved();
        var engine = new EngineClient();
        engine.Exited += _ => FreeWindow();          // a window without an engine must not keep a new Ellis from starting
        var win = new MainWindow(tray);
        MainWindow = win;
        SessionEnd.Watch(win.EndSession);
        try { engine.Start(tray); }
        catch (Exception ex)
        {
            LogUi("engine start", ex);
            MessageBox.Show(EngineClient.WhyNoStart(ex), "Ellis", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }
        win.Boot();
    }

    static Mutex? _window;

    /// <summary>True when this is the only Ellis window (or start of one); it counts as one until it ends or FreeWindow.</summary>
    public static bool TakeWindow(string name)
    {
        try
        {
            var m = new Mutex(false, name, out bool first);
            if (first) { _window = m; return true; }
            m.Dispose();
            return false;
        }
        catch (UnauthorizedAccessException) { return false; }           // one that runs as administrator
        catch (Exception) { return true; }                               // a name in use for something else: never a reason not to start
    }

    public static void FreeWindow() => Interlocked.Exchange(ref _window, null)?.Dispose();

    public enum Other { None, Shown, Silent }

    /// <summary>
    /// Whether another Ellis is there. Shown: it took over (its window opens). Silent: it is there, but nobody took the
    /// message; before, clicking Ellis then did nothing at all. An engine that is just closing (Setup ended the old
    /// version a moment ago) still holds the mutex, so this keeps looking for a few seconds: None as soon as it is gone.
    /// startMs: how long to wait instead for one that is only starting, whose engine cannot take the message yet.
    /// </summary>
    public static Other HandOver(string mutex, string showEvent, bool tray, int waitMs, int startMs = 0)
    {
        var begin = DateTime.UtcNow;
        while (AlreadyRunning(mutex))
        {
            if (!tray && SignalFirstInstance(showEvent)) return Other.Shown;
            if ((DateTime.UtcNow - begin).TotalMilliseconds >= (startMs > waitMs && !Listens(showEvent) ? startMs : waitMs)) return Other.Silent;
            Thread.Sleep(300);
        }
        return Other.None;
    }

    /// <summary>False while no engine has made the "show window" event yet. One of an administrator's Ellis cannot be opened,
    /// but it is there.</summary>
    static bool Listens(string showEvent)
    {
        try
        {
            if (!EventWaitHandle.TryOpenExisting(showEvent, out var e)) return false;
            e.Dispose();
            return true;
        }
        catch (UnauthorizedAccessException) { return true; }
    }

    /// <summary>True when another Ellis holds the mutex. One that runs as administrator holds a mutex this process may
    /// not open: that is still another Ellis, and the exception would leave this one running with no window.</summary>
    public static bool AlreadyRunning(string name)
    {
        try
        {
            if (!Mutex.TryOpenExisting(name, out var m)) return false;
            m.Dispose();
            return true;
        }
        catch (UnauthorizedAccessException) { return true; }
    }

    /// <summary>The full path of what Explorer passed on. For a drive it writes "D:\", and Windows reads the \" at its end
    /// as a quotation mark: D:" is what arrives here. No path can hold that mark, so it is turned back, and before
    /// GetFullPath: that would take D:" for a file in the current folder.</summary>
    public static string WholePath(string p) => System.IO.Path.GetFullPath(p.EndsWith('"') ? p[..^1] + "\\" : p);

    /// <summary>Same format as app.py's queue_scan_request: a JSON list of absolute paths, written then renamed.</summary>
    static void QueueScanRequest(List<string> paths)
    {
        try
        {
            var ps = paths.Where(p => !string.IsNullOrWhiteSpace(p)).Select(WholePath).Take(200).ToList();
            if (ps.Count == 0) return;
            var dir = System.IO.Path.Combine(DataDir.Path, "scan-requests");
            Directory.CreateDirectory(dir);
            var stamp = DateTime.UtcNow.Ticks * 100 + "-" + Environment.ProcessId;
            var tmp = System.IO.Path.Combine(dir, stamp + ".tmp");
            File.WriteAllText(tmp, JsonSerializer.Serialize(ps));
            File.Move(tmp, System.IO.Path.Combine(dir, stamp + ".json"), true);
        }
        catch (Exception ex) { LogUi("scan request", ex); }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr OpenEventW(uint access, bool inherit, string name);
    [DllImport("kernel32.dll")] static extern bool SetEvent(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(uint pid);

    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);

    /// <summary>Asks the running Ellis to show itself. False when nobody took the message (the event is still set a
    /// moment later: this takes it back).</summary>
    static bool SignalFirstInstance(string name)
    {
        try { AllowSetForegroundWindow(0xFFFFFFFF); } catch { }
        var h = OpenEventW(0x0002 | 0x00100000, false, name);            // EVENT_MODIFY_STATE | SYNCHRONIZE
        if (h == IntPtr.Zero) return false;
        try
        {
            SetEvent(h);
            Thread.Sleep(700);                                          // the engine waits on it all the time
            return WaitForSingleObject(h, 0) != 0;
        }
        finally { CloseHandle(h); }
    }

    public static void LogUi(string what, Exception ex)
    {
        try
        {
            var dir = System.IO.Path.Combine(DataDir.Path, "native");
            Directory.CreateDirectory(dir);
            var log = System.IO.Path.Combine(dir, "ui-crash.log");
            // (an error that comes again and again must not fill the disk: past 4 MB only the newest part stays)
            if (new FileInfo(log) is { Exists: true, Length: > 4 << 20 }) File.WriteAllText(log, File.ReadAllText(log)[^(1 << 20)..]);
            File.AppendAllText(log, $"{DateTime.Now:s} {what}: {ex}\n\n");
        }
        catch { }
    }
}
