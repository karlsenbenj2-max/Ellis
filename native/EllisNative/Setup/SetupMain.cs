// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;

using System.Text;

namespace Ellis.Setup;

/// <summary>
/// Ellis.exe is also its own Setup and uninstaller, so a release is one signed-able program:
///
///   Ellis-Setup-5.0.0.exe   (this exe under that name, or Ellis.exe --setup)
///       [--silent --accept-terms] [--dir PATH] [--no-shortcuts] [--no-register] [--desktop-shortcut]
///       [--autostart] [--launch] [--update]
///   Ellis.exe --uninstall [--quiet] [--delete-data] [--delete-quarantine] [--files-only] [--install-dir PATH]
///
/// The command lines and exit codes are installer/setup.py's and uninstall.py's: 0 done, 1 failed, 2 bad arguments,
/// 3 another Setup is running (or, for the uninstaller, not an Ellis folder). --update is how Ellis installs an update it
/// downloaded and verified: silently when this computer already agreed to this version's rules, with the wizard
/// otherwise. A silent update keeps the shortcuts and start-up choice the install already has.
/// </summary>
public static class SetupMain
{
    public static bool IsSetup(string[] args)
    {
        if (args.Contains("--setup")) return true;
        var name = System.IO.Path.GetFileName(Environment.ProcessPath ?? "");
        return name.StartsWith("Ellis-Setup", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsUninstall(string[] args) => args.Contains("--uninstall");

    static readonly string[] SetupFlags = { "--setup", "--silent", "--no-shortcuts", "--no-register", "--desktop-shortcut", "--autostart", "--launch", "--accept-terms", "--update" };
    static readonly string[] UninstallFlags = { "--uninstall", "--quiet", "--delete-data", "--delete-quarantine", "--files-only", "--from-temp" };

    /// <summary>Flags and "--name value" options; null when something unknown was given.</summary>
    static (HashSet<string> flags, Dictionary<string, string> opts)? Parse(string[] args, string[] flags, string[] withValue)
    {
        var f = new HashSet<string>(); var o = new Dictionary<string, string>();
        for (int i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (flags.Contains(a)) f.Add(a);
            else if (withValue.Contains(a) && i + 1 < args.Length) o[a] = args[++i];
            else return null;
        }
        return (f, o);
    }

    [DllImport("kernel32.dll")] static extern bool GetProcessAffinityMask(IntPtr process, out nuint own, out nuint all);
    [DllImport("kernel32.dll")] static extern bool SetProcessAffinityMask(IntPtr process, nuint mask);

    /// <summary>The engine runs at low priority on a few processors, and up to 1.7.9 it passed that on to the Setup of an
    /// update, which passed it on to the new Ellis window. A Setup with that priority goes back to normal.</summary>
    static void FullSpeed()
    {
        try
        {
            using var me = Process.GetCurrentProcess();
            if (me.PriorityClass != ProcessPriorityClass.BelowNormal) return;
            me.PriorityClass = ProcessPriorityClass.Normal;
            if (GetProcessAffinityMask(me.Handle, out _, out var all) && all != 0) SetProcessAffinityMask(me.Handle, all);
        }
        catch (Exception e) { Inst.Log("priority:", e.Message); }
    }

    public static int RunSetup(Application app, string[] args)
    {
        var p = Parse(args, SetupFlags, new[] { "--dir", "--payload" });
        Inst.SetLog("Ellis-setup.log");
        Inst.Log("Ellis Setup", Inst.Version, "args", string.Join(" ", args), Inst.Sandbox != null ? "SANDBOX " + Inst.Sandbox : "");
        if (p == null) return 2;
        FullSpeed();
        var (f, o) = p.Value;
        bool silent = f.Contains("--silent");
        Inst.SetAppId("Ellis.Ellis.Setup");
        if (!Inst.SingleInstance("EllisSetup"))
        {
            if (!silent) MessageBox.Show("Ellis Setup is already open.", "Ellis Setup", MessageBoxButton.OK, MessageBoxImage.Information);
            return 3;
        }
        if (!silent && !f.Contains("--update") && Inst.Sandbox == null && Inst.OtherAccount())
        {
            Inst.Log("refused: started with the rights of another account than the desktop's");
            MessageBox.Show("Setup was started with another account's administrator rights, so Ellis would be installed for that account and not for yours.\n\nEllis needs no administrator rights: close this, and open Setup with a double-click.",
                            "Ellis Setup", MessageBoxButton.OK, MessageBoxImage.Warning);
            return 1;
        }
        var inst = new Installer(o.GetValueOrDefault("--payload"));
        bool agreedBefore = false;
        if (f.Contains("--update"))
        {
            agreedBefore = Rules.Accepted(Inst.DataDirPath);
            silent = agreedBefore;
            Inst.Log(agreedBefore ? "update: the rules of this version were already agreed on this computer; installing silently"
                                  : "update: these rules have not been agreed on this computer yet; opening the wizard");
        }
        if (!silent)
        {
            try
            {
                OneClick.Watch();
                Theme.Apply(Theme.OfSetup);
                TextSize.Apply(null);
                var w = new SetupWindow(inst);
                app.MainWindow = w;
                w.ShowDialog();
                return w.Succeeded ? 0 : 1;
            }
            catch (Exception e)
            {
                Inst.Log("wizard failed", e.ToString());
                MessageBox.Show($"Setup could not open its window:\n{e.Message}\n\nA log is in {Inst.LogPath}.", "Ellis Setup", MessageBoxButton.OK, MessageBoxImage.Error);
                return 1;
            }
        }
        if (!Rules.Loaded) { Inst.Log("silent install refused: the rules in this copy of Setup are damaged"); return 1; }
        if (agreedBefore) Inst.Log("terms of use already agreed:", Rules.TermsStamp());
        else if (!f.Contains("--accept-terms")) { Inst.Log("silent install refused: --accept-terms was not given (read TERMS.md first)"); return 2; }
        else
        {
            Inst.Log("terms of use accepted with --accept-terms:", Rules.TermsStamp());
            SetupWindow.RecordRules("Setup --accept-terms");
        }
        var folder = o.GetValueOrDefault("--dir") ?? Inst.DefaultInstallDir();
        if (!o.ContainsKey("--dir"))
        {
            var e = Inst.ReadUninstallEntry();
            if (e != null && e.TryGetValue("InstallLocation", out var loc) && loc is string l && l != "" && File.Exists(System.IO.Path.Combine(l, Inst.ExeName))) folder = l;
        }
        bool startMenu = !f.Contains("--no-shortcuts"), desktop = f.Contains("--desktop-shortcut") && startMenu, auto = f.Contains("--autostart");
        if (f.Contains("--update") && Inst.InstalledVersion(folder) != null)
        {
            // keep what the install already has (the web Setup dropped the desktop shortcut and start-up entry here)
            startMenu &= File.Exists(Inst.StartMenuLnk());
            desktop |= File.Exists(Inst.DesktopLnk());
            auto |= Inst.RunIsOurs(folder);
        }
        if (Inst.InstalledVersion(folder) is { } have && Inst.IsNewer(have)) Inst.Log("this Setup is older than the installed Ellis", have, "- replacing it with", Inst.Version);
        bool ok = inst.Run(folder, startMenu, desktop, auto, register: !f.Contains("--no-register"));
        // Setup closed Ellis before it copied anything. If the install then failed, the version that was there is still
        // there (or was put back), and it is started again: a failed update must not leave the PC without protection.
        if (f.Contains("--launch") && ShouldLaunch(ok, folder)) SetupWindow.LaunchInstalled(System.IO.Path.GetFullPath(folder));
        if (!ok) Inst.Log("error:", inst.Snapshot().Error);
        return ok ? 0 : 1;
    }

    public static bool ShouldLaunch(bool ok, string folder) =>
        ok || (File.Exists(System.IO.Path.Combine(folder, Inst.ExeName)) && Inst.FindRunning(folder).Count == 0);

    public static int RunUninstall(Application app, string[] args)
    {
        var p = Parse(args, UninstallFlags, new[] { "--install-dir", "--parent-pid" });
        bool fromTemp = args.Contains("--from-temp");
        Inst.SetLog("Ellis-uninstall.log", append: fromTemp);
        Inst.Log("Ellis uninstall", Inst.Version, "args", string.Join(" ", args), "exe", Environment.ProcessPath, Inst.Sandbox != null ? "SANDBOX " + Inst.Sandbox : "");
        if (p == null) return 2;
        var (f, o) = p.Value;
        bool quiet = f.Contains("--quiet");
        Inst.SetAppId("Ellis.Ellis.Uninstall");
        var folder = o.GetValueOrDefault("--install-dir") ?? System.IO.Path.GetDirectoryName(Environment.ProcessPath);
        if (folder != null) try { folder = System.IO.Path.GetFullPath(folder.Trim().Trim('"')); } catch { }
        if (Uninstaller.RefuseReason(folder) is { } why)
        {
            Inst.Log("refused:", why);
            if (!quiet) MessageBox.Show(why, "Uninstall Ellis", MessageBoxButton.OK, MessageBoxImage.Warning);
            return 3;
        }
        if (!fromTemp && Inst.IsInside(Environment.ProcessPath ?? "", folder!))
        {
            var passthru = args.Where(x => x is "--quiet" or "--delete-data" or "--delete-quarantine" or "--files-only");
            try { Uninstaller.RelaunchFromTemp(folder!, passthru); return 0; }
            catch (Exception e) { Inst.Log("could not relaunch from temp, continuing in place:", e.Message); }
        }
        int? parent = o.TryGetValue("--parent-pid", out var pp) && int.TryParse(pp, out var n) ? n : null;
        var un = new Uninstaller(folder!, f.Contains("--files-only"), parent);
        try
        {
            // the same name as Setup's: installing and removing at the same time would leave half of each
            if (!Inst.SingleInstance("EllisSetup"))
            {
                Inst.Log("refused: Setup or another uninstall is open");
                if (!quiet) MessageBox.Show("Ellis Setup, or another uninstall of Ellis, is already open. Finish that one first.", "Uninstall Ellis", MessageBoxButton.OK, MessageBoxImage.Information);
                return 3;
            }
            if (quiet) return un.Run(f.Contains("--delete-data"), f.Contains("--delete-quarantine")) ? 0 : 1;
            OneClick.Watch();
            Theme.Apply(Theme.OfSetup);
            TextSize.Apply(null);
            var hard = f.Contains("--files-only") ? null : Uninstaller.HardeningInfo();
            var w = new UninstallWindow(un, hard);
            app.MainWindow = w;
            w.ShowDialog();
            return w.Succeeded ? 0 : 1;
        }
        finally
        {
            if (fromTemp) Uninstaller.ScheduleSelfDelete();
        }
    }
}
