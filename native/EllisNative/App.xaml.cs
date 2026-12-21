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

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += (_, ex) => { LogUi("unhandled", ex.Exception); ex.Handled = true; };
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

        // The engine owns the real mutex; this only looks whether another Ellis already holds it.
        var suffix = DataDir.InstanceSuffix;
        if (AlreadyRunning(MutexName + suffix))
        {
            if (!tray) SignalFirstInstance(ShowEventName + suffix);
            Shutdown(0);
            return;
        }

        Theme.Apply("modern");
        var engine = new EngineClient();
        var win = new MainWindow(tray);
        MainWindow = win;
        try { engine.Start(tray); }
        catch (Exception ex)
        {
            LogUi("engine start", ex);
            MessageBox.Show("Ellis could not start its engine:\n\n" + ex.Message, "Ellis", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }
        win.Boot();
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

    /// <summary>Same format as app.py's queue_scan_request: a JSON list of absolute paths, written then renamed.</summary>
    static void QueueScanRequest(List<string> paths)
    {
        try
        {
            var ps = paths.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => System.IO.Path.GetFullPath(p)).Take(200).ToList();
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

    static void SignalFirstInstance(string name)
    {
        try { AllowSetForegroundWindow(0xFFFFFFFF); } catch { }
        var h = OpenEventW(0x0002, false, name);
        if (h != IntPtr.Zero) { SetEvent(h); CloseHandle(h); }
    }

    public static void LogUi(string what, Exception ex)
    {
        try
        {
            var dir = System.IO.Path.Combine(DataDir.Path, "native");
            Directory.CreateDirectory(dir);
            File.AppendAllText(System.IO.Path.Combine(dir, "ui-crash.log"), $"{DateTime.Now:s} {what}: {ex}\n\n");
        }
        catch { }
    }
}
