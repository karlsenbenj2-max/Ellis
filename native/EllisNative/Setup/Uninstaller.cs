// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Diagnostics;

using System.Text;

namespace Ellis.Setup;

/// <summary>
/// installer/uninstall.py's Uninstaller. It deletes only inside the recorded install folder, only when that folder holds
/// Ellis.exe and is not a system or personal folder, and only the files in installed-files.txt plus the known program
/// parts. Registry values, shortcuts and the Run entry go only when they point at this folder. Undoing Windows hardening
/// and releasing files Gatekeeper stopped use Ellis's own Python code (engine\uninstall_host.py), run by the engine
/// this exe carries.
/// </summary>
public sealed class Uninstaller
{
    readonly object _lock = new();
    readonly Progress _p = new();
    public readonly string Folder;
    readonly bool _filesOnly;
    readonly int? _parentPid;

    public Uninstaller(string folder, bool filesOnly = false, int? parentPid = null)
    {
        Folder = System.IO.Path.GetFullPath(folder);
        _filesOnly = filesOnly;
        _parentPid = parentPid;
    }

    public Progress Snapshot()
    {
        lock (_lock)
            return new Progress
            {
                State = _p.State, Error = _p.Error, Summary = _p.Summary.ToList(),
                Tasks = _p.Tasks.Select(t => new TaskItem { Key = t.Key, Label = t.Label, State = t.State }).ToList(),
            };
    }

    void Task(string key, string state) { lock (_lock) foreach (var t in _p.Tasks) if (t.Key == key) t.State = state; }

    public static string? RefuseReason(string? folder)
    {
        if (string.IsNullOrEmpty(folder)) return "No install folder was given.";
        string n;
        try { n = Inst.Norm(folder); } catch { return $"{folder} is not a folder name Windows accepts."; }
        if (n.Length <= 3 || Inst.ProtectedDirs().Contains(n)) return $"{folder} is a system or personal folder, so nothing was removed.";
        if (!Directory.Exists(folder)) return $"{folder} does not exist.";
        if (!File.Exists(System.IO.Path.Combine(folder, Inst.ExeName))) return $"{folder} does not contain Ellis.exe, so nothing was removed.";
        if (Inst.IsLinkOrJunction(folder)) return $"{folder} is a link to another folder, so nothing was removed.";
        return null;
    }

    public static List<string> TripwireFiles()
    {
        var seen = new HashSet<string>();
        var o = new List<string>();
        foreach (var d in Inst.TripwireDirs())
        {
            var p = System.IO.Path.Combine(d, Inst.TripName);
            if (!seen.Add(Inst.Norm(p))) continue;
            if (File.Exists(p) && !Inst.IsLinkOrJunction(p)) o.Add(p);
        }
        return o;
    }

    public static int QuarantineCount()
    {
        try { return Directory.EnumerateFileSystemEntries(System.IO.Path.Combine(Inst.DataDirPath, "Quarantine")).Count(e => !System.IO.Path.GetFileName(e).StartsWith('.')); }
        catch { return 0; }
    }

    // ------------------------------------------------------------------ the Python helper
    /// <summary>Runs engine\uninstall_host.py and returns its JSON answer (null if it could not run).</summary>
    public static JsonObject? Helper(string cmd, int timeoutS)
    {
        try
        {
            var dir = EngineClient.Unpack();
            var psi = new ProcessStartInfo(System.IO.Path.Combine(dir, "ellis-engine.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir,
            };
            foreach (var a in new[] { "-X", "utf8", System.IO.Path.Combine(dir, "app", "uninstall_host.py"), cmd, Inst.DataDirPath }) psi.ArgumentList.Add(a);
            psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEndAsync();
            _ = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutS * 1000)) { try { p.Kill(true); } catch { } Inst.Log("helper", cmd, "timed out"); return null; }
            var line = o.Result.Split('\n').LastOrDefault(l => l.TrimStart().StartsWith('{'));
            Inst.Log("helper", cmd, line?.Trim());
            return line == null ? null : JsonNode.Parse(line) as JsonObject;
        }
        catch (Exception e) { Inst.Log("helper", cmd, "failed", e.Message); return null; }
    }

    /// <summary>{"backup", "script", "folder"} when Windows hardening is in place, else null.</summary>
    public static JsonObject? HardeningInfo() => Helper("info", 60)?["hardening"] as JsonObject;

    // ------------------------------------------------------------------ the uninstall itself
    public bool Run(bool deleteData = false, bool deleteQuarantine = false, bool undoHard = false, JsonObject? hard = null)
    {
        var f = Folder;
        hard ??= _filesOnly ? null : HardeningInfo();
        bool doUndo = undoHard && hard != null && J.Bool(hard, "script") && !_filesOnly;
        var tasks = new List<TaskItem> { new() { Key = "close", Label = "Close Ellis" } };
        if (doUndo) tasks.Add(new() { Key = "hard", Label = "Undo Windows hardening" });
        if (!_filesOnly)
        {
            tasks.Add(new() { Key = "run", Label = "Remove start-with-Windows entry" });
            tasks.Add(new() { Key = "trip", Label = "Remove tripwire files" });
            tasks.Add(new() { Key = "lnk", Label = "Remove shortcuts" });
        }
        tasks.Add(new() { Key = "files", Label = "Remove program files" });
        if (!_filesOnly)
        {
            tasks.Add(new() { Key = "reg", Label = "Remove from Apps in Settings" });
            if (deleteData || deleteQuarantine) tasks.Add(new() { Key = "data", Label = deleteData ? "Delete your data" : "Delete quarantined files" });
        }
        lock (_lock) { _p.State = "running"; _p.Error = ""; _p.Tasks = tasks; }
        Inst.Log("uninstall", f, $"delete_data={deleteData} delete_quarantine={deleteQuarantine} undo={doUndo} files_only={_filesOnly}");
        var summary = new List<(string, string)>();
        try
        {
            if (RefuseReason(f) is { } why) throw new SetupError(why);
            bool registered = !_filesOnly && Inst.UninstallEntryMatches(f);

            Task("close", "run");
            if (Inst.FindRunning(f).Count > 0 && !Inst.TerminateRunning(f))
                throw new SetupError("Ellis is still running and could not be closed. Quit it from its tray icon and try again.");
            Task("close", "ok");

            bool undone = false;
            if (doUndo)
            {
                Task("hard", "run");
                var r = Helper("undo", 960);
                undone = r != null && r["rc"]?.GetValue<int>() == 0;
                Task("hard", undone ? "ok" : "bad");
            }

            if (!_filesOnly)
            {
                Task("run", "run");
                Inst.RemoveRunIfOurs(f);
                Inst.RemoveExplorerMenuIfOurs(f);
                Inst.RemoveNotificationSender();
                Task("run", "ok");

                Task("trip", "run");
                var left = TripwireFiles().Where(p => !RmFile(p, 4)).ToList();
                foreach (var p in left) Inst.Log("tripwire file could not be removed:", p);
                var rel = Helper("release", 120);
                int freed = rel?["freed"]?.GetValue<int>() ?? 0;
                var stuck = (rel?["stuck"] as JsonArray)?.Select(x => x?.GetValue<string>() ?? "").ToList() ?? new();
                Inst.Log("gatekeeper: files allowed to run again", freed, "not released", stuck.Count);
                if (freed > 0 || stuck.Count > 0)
                    summary.Add(("Gatekeeper", $"{freed} file(s) it had stopped from running can be started again."
                        + (stuck.Count > 0 ? $" {stuck.Count} could not be released: " + string.Join("; ", stuck.Take(3)) : "")));
                Task("trip", left.Count > 0 ? "bad" : "ok");

                Task("lnk", "run");
                var removed = Inst.RemoveShortcutsIfOurs(f, new[] { Inst.StartMenuLnk(), Inst.DesktopLnk() });
                Inst.Log("shortcuts removed", string.Join(", ", removed));
                Task("lnk", "ok");
            }

            Task("files", "run");
            if (_parentPid is int pp) Inst.WaitForPid(pp, 15000);      // the copy of Ellis.exe that started this one must be gone
            if (Inst.FindRunning(f).Count > 0 && !Inst.TerminateRunning(f))   // started again while the admin prompt was up
                throw new SetupError("Ellis is still running and could not be closed. Quit it from its tray icon and try again.");
            var leftovers = RemoveFiles();
            bool exeGone = !File.Exists(System.IO.Path.Combine(f, Inst.ExeName));
            Task("files", exeGone ? "ok" : "bad");
            if (!exeGone) throw new SetupError("Ellis.exe is in use and could not be removed. Restart the PC and run the uninstaller again from Settings, Apps.");
            summary.Add(("Program", leftovers.Count > 0 ? $"Removed. {leftovers.Count} item(s) that Setup did not put there were left in {f}." : $"Removed from {f}"));

            if (!_filesOnly)
            {
                Task("reg", "run");
                if (registered) Inst.DeleteUninstallEntry();
                Task("reg", registered ? "ok" : "skip");

                bool keepHard = hard != null && !undone;
                if (deleteData || deleteQuarantine)
                {
                    Task("data", "run");
                    RemoveData(deleteData, deleteQuarantine, keepHard);
                    Task("data", "ok");
                }
                var dd = Inst.DataDirPath;
                if (Directory.Exists(dd))
                {
                    if (deleteData) summary.Add(("Your data", "Deleted" + (Directory.EnumerateFileSystemEntries(dd).Any() ? ", except what is listed below." : ".")));
                    else summary.Add(("Your data", $"Kept in {dd}"));
                    int qn = QuarantineCount();
                    if (qn > 0) summary.Add(("Quarantine", $"Kept, {qn} file(s). They are scrambled and harmless."));
                }
                if (hard != null)
                {
                    var hf = J.Str(hard, "folder");
                    if (undone) summary.Add(("Hardening", "Undone. Restart the PC to finish."));
                    else if (doUndo) summary.Add(("Hardening", $"Not undone (Windows permission was not given). Still in place; the undo script is kept in {hf}."));
                    else summary.Add(("Hardening", $"Still in place. The undo script is kept in {hf}."));
                }
            }
            lock (_lock) { _p.State = "done"; _p.Summary = summary; }
            Inst.Log("done", string.Join(" | ", summary.Select(s => s.Item1 + ": " + s.Item2)));
            return true;
        }
        catch (Exception e)
        {
            Inst.Log("FAILED:", e.ToString());
            lock (_lock)
            {
                foreach (var t in _p.Tasks) if (t.State == "run") t.State = "bad";
                _p.State = "error";
                _p.Error = e is SetupError ? e.Message : $"{e.GetType().Name}: {e.Message}";
            }
            return false;
        }
    }

    static bool RmFile(string p, int tries = 20)
    {
        for (int i = 0; i < tries; i++)
        {
            try
            {
                if (!File.Exists(p)) return true;
                File.SetAttributes(p, FileAttributes.Normal);
                File.Delete(p);
                return true;
            }
            catch { if (i == tries - 1) return false; Thread.Sleep(250); }
        }
        return false;
    }

    static bool RmTree(string p, int tries = 12)
    {
        for (int i = 0; i < tries; i++)
        {
            try { Installer.Remove(p); } catch { }
            if (!Directory.Exists(p)) return true;
            Thread.Sleep(250);
        }
        return false;
    }

    List<string> RemoveFiles()
    {
        var f = Folder;
        var (_, rels) = Inst.ReadManifest(f);
        var realF = RealPath(f);
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rel in rels ?? new())
        {
            var p = System.IO.Path.Combine(f, rel);
            // a subfolder swapped for a link to somewhere else is skipped
            if (!Inst.IsInside(p, f) || !Inst.IsInside(RealPath(p), realF)) continue;
            if (File.Exists(p)) RmFile(p, 4);
            var d = System.IO.Path.GetDirectoryName(p);
            while (d != null && Inst.IsInside(d, f)) { dirs.Add(d); d = System.IO.Path.GetDirectoryName(d); }
        }
        foreach (var name in new[] { "_internal", Inst.Staging, Inst.OldFiles })
        {
            var p = System.IO.Path.Combine(f, name);
            if (Directory.Exists(p) && !Inst.IsLinkOrJunction(p) && Inst.IsInside(p, f)) RmTree(p);
        }
        foreach (var name in new[] { Inst.ExeName, Inst.OldUninstaller })
        {
            var p = System.IO.Path.Combine(f, name);
            if (File.Exists(p)) RmFile(p);
        }
        foreach (var d in dirs.OrderByDescending(x => x.Length)) try { Directory.Delete(d); } catch { }
        if (File.Exists(System.IO.Path.Combine(f, Inst.ExeName))) return new();       // keep the file list so a retry knows what to remove
        RmFile(System.IO.Path.Combine(f, Inst.Manifest), 2);
        try { Directory.Delete(f); return new(); }
        catch
        {
            var left = Directory.Exists(f) ? Directory.EnumerateFileSystemEntries(f).Select(System.IO.Path.GetFileName).Select(x => x ?? "").ToList() : new();
            Inst.Log("left in install folder (not ours):", string.Join(", ", left));
            return left;
        }
    }

    /// <summary>The path with links and junctions resolved, as Python's os.path.realpath.</summary>
    static string RealPath(string p)
    {
        try
        {
            var full = System.IO.Path.GetFullPath(p);
            var parts = full.Split('\\');
            var cur = parts[0] + "\\";
            foreach (var part in parts.Skip(1).Where(x => x.Length > 0))
            {
                cur = System.IO.Path.Combine(cur, part);
                FileSystemInfo fi = Directory.Exists(cur) ? new DirectoryInfo(cur) : new FileInfo(cur);
                if (fi.Exists && fi.LinkTarget != null && fi.ResolveLinkTarget(true) is { } t) cur = t.FullName;
            }
            return cur;
        }
        catch { return p; }
    }

    void RemoveData(bool deleteData, bool deleteQuarantine, bool keepHard)
    {
        var dd = Inst.DataDirPath;
        if (!Directory.Exists(dd) || Inst.IsLinkOrJunction(dd)) return;
        // only the real %LOCALAPPDATA%\Ellis, or the test data folder a sandboxed run was given
        if (Inst.Norm(dd) != Inst.Norm(Inst.RealDataDir) && Inst.Sandbox == null) return;
        Inst.EndEngines(dd);
        foreach (var p in Directory.EnumerateFileSystemEntries(dd).ToList())
        {
            var low = System.IO.Path.GetFileName(p).ToLowerInvariant();
            if (low == "quarantine") { if (!deleteQuarantine) continue; }
            else if (low == "hardening") { if (keepHard || !deleteData) continue; }
            else if (!deleteData) continue;
            if (Directory.Exists(p) && !Inst.IsLinkOrJunction(p)) RmTree(p, 4);
            else RmFile(p, 4);
        }
        try { Directory.Delete(dd); } catch { }
    }

    // ------------------------------------------------------------------ running from %TEMP%
    /// <summary>Windows can't delete a running exe, so the uninstaller copies itself to a fresh %TEMP% folder, starts the
    /// copy with --from-temp --install-dir &lt;folder&gt; --parent-pid &lt;pid&gt;, and exits.</summary>
    public static void RelaunchFromTemp(string folder, IEnumerable<string> passthru)
    {
        var tmp = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "Ellis-uninstall-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(tmp);
        var exe = System.IO.Path.Combine(tmp, "Ellis-uninstall.exe");
        File.Copy(Environment.ProcessPath!, exe);
        Inst.Log("relaunching from", exe);
        var args = new List<string> { "--uninstall", "--from-temp", "--install-dir", folder, "--parent-pid", Environment.ProcessId.ToString(CultureInfo.InvariantCulture) };
        args.AddRange(passthru);
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = tmp };
        foreach (var a in args) psi.ArgumentList.Add(a);
        // .NET unpacks this exe's native parts into the same folder, so removing the folder afterwards leaves nothing
        psi.Environment["DOTNET_BUNDLE_EXTRACT_BASE_DIR"] = System.IO.Path.Combine(tmp, "x");
        Process.Start(psi)?.Dispose();
    }

    /// <summary>After exit, deletes the temp copy's own folder (only one this created under %TEMP%).</summary>
    public static void ScheduleSelfDelete()
    {
        var d = System.IO.Path.GetDirectoryName(Environment.ProcessPath ?? "");
        if (d == null || !Inst.IsInside(d, System.IO.Path.GetTempPath()) || !System.IO.Path.GetFileName(d).StartsWith("Ellis-uninstall-", StringComparison.Ordinal)) return;
        Inst.Log("scheduling removal of", d);
        var cmd = System.IO.Path.Combine(Inst.System32(), "cmd.exe");
        var ping = System.IO.Path.Combine(Inst.System32(), "PING.EXE");
        var psi = new ProcessStartInfo(cmd)
        {
            // one raw command line (cmd does its own parsing); the path travels in an environment variable
            // tries every 2 seconds for a minute: the exe can only go once this process has fully exited
            Arguments = $"/d /c \"for /l %i in (1,1,30) do (\"{ping}\" -n 3 127.0.0.1 >nul & rmdir /s /q \"%EL_TMPDIR%\" 2>nul & if not exist \"%EL_TMPDIR%\" exit /b 0)\"",
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Inst.System32(),
        };
        psi.Environment["EL_TMPDIR"] = d;
        try { Process.Start(psi)?.Dispose(); } catch { }
    }
}
