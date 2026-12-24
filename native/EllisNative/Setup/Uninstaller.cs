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
    public static JsonObject? HardeningInfo()
    {
        var r = Helper("info", 60);
        // an answer that did not come is not "nothing was changed": {"unknown": true}
        return r == null || !r.ContainsKey("hardening") ? new JsonObject { ["unknown"] = true } : r["hardening"] as JsonObject;
    }

    /// <summary>What the release helper's answer means: (files freed, files still blocked, why it is not known, or "").</summary>
    public static (int freed, List<string> stuck, string unread) Released(JsonObject? r)
    {
        if (r == null) return (0, new(), "Ellis's helper did not answer");
        if (J.Str(r, "error") is { Length: > 0 } e) return (0, new(), e);
        return ((int)J.Long(r, "freed"), J.Arr(r, "stuck").Select(x => x?.ToString() ?? "").ToList(), J.Str(r, "unread"));
    }

    /// <summary>What became of the undo, in words. 1223 is Windows' code for a prompt that was declined.</summary>
    public static string UndoText(JsonObject? r)
    {
        const string how = " Your earlier settings are still saved in Windows: install Ellis again and choose Undo on the Harden Windows page.";
        long rc = r != null && r["rc"] is JsonValue ? J.Long(r, "rc", -1) : -1;
        if (rc == 0) return "Undone. Restart the PC to finish.";
        if (rc == 1223) return "Not undone: Windows permission was not given." + how;
        return "Not undone, or only in part: the undo did not finish" + (rc > 0 ? " (code " + rc + ")." : ".") + how;
    }

    // ------------------------------------------------------------------ the uninstall itself
    public bool Run(bool deleteData = false, bool deleteQuarantine = false, bool undoHard = false, JsonObject? hard = null)
    {
        var f = Folder;
        hard ??= _filesOnly ? null : HardeningInfo();
        bool hardUnknown = J.Bool(hard, "unknown"), gateLeft = false;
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
            // the engine stops by itself once Ellis.exe is gone; until then it could block a file again behind our back
            if (!_filesOnly) Inst.EndEngines(Inst.DataDirPath);
            Task("close", "ok");

            bool undone = false;
            JsonObject? undo = null;
            if (doUndo)
            {
                Task("hard", "run");
                undo = Helper("undo", 960);
                undone = undo != null && undo["rc"] is JsonValue && J.Long(undo, "rc", -1) == 0;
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
                var (freed, stuck, unread) = Released(Helper("release", 120));
                gateLeft = stuck.Count > 0 || unread != "";             // then its list is kept, also with "delete my data"
                Inst.Log("gatekeeper: files allowed to run again", freed, "not released", stuck.Count, unread);
                if (freed > 0 || gateLeft)
                    summary.Add(("Gatekeeper", (freed > 0 ? $"{freed} file(s) it had stopped from running can be started again." : "")
                        + (stuck.Count > 0 ? $" {stuck.Count} could not be released: " + string.Join("; ", stuck.Take(3)) + (stuck.Count > 3 ? " and more." : ".") : "")
                        + (unread != "" ? $" Its list could not be read completely ({unread}), so a file may still be stopped from running." : "")
                        + (gateLeft ? $" The list is kept in {System.IO.Path.Combine(Inst.DataDirPath, "gatekeeper.json")}: install Ellis again and unblock them on the Blocked programs page." : "")));
                Task("trip", left.Count > 0 || gateLeft ? "bad" : "ok");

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
                var dd = Inst.DataDirPath;
                bool hadData = Directory.Exists(dd);
                if (deleteData || deleteQuarantine)
                {
                    Task("data", "run");
                    var (kept, links, whyNot) = RemoveData(deleteData, deleteQuarantine, keepHard, gateLeft);
                    Task("data", kept.Count > 0 || links.Count > 0 || whyNot != "" ? "bad" : "ok");
                    if (whyNot != "") summary.Add(("Not deleted", whyNot));
                    if (links.Count > 0) summary.Add(("Not deleted", string.Join("; ", links) + ". Delete that yourself if you don't want to keep it."));
                    if (kept.Count > 0) summary.Add(("Not deleted", string.Join(", ", kept.Take(6)) + (kept.Count > 6 ? $" and {kept.Count - 6} more" : "") + " (in use, or access was denied)."));
                }
                else RemoveEngines();
                if (deleteData && hadData && OwnDataDirProblem() == "") summary.Add(("Your data", Deleted(dd) + " The setup and uninstall logs stay in your Temp folder."));
                if (Directory.Exists(dd))
                {
                    if (!deleteData) summary.Add(("Your data", $"Kept in {dd}"));
                    int qn = QuarantineCount();
                    if (qn > 0) summary.Add(("Quarantine", $"Kept, {qn} file(s). They are scrambled so they can't run by accident."));
                }
                if (hardUnknown) summary.Add(("Hardening", "Ellis could not check whether its Windows hardening is still in place. If you used the Harden Windows page, install Ellis again and choose Undo there."));
                else if (doUndo) summary.Add(("Hardening", UndoText(undo)));
                else if (hard != null) summary.Add(("Hardening", "Still in place. Your earlier settings are saved in Windows: to put them back later, install Ellis again and choose Undo on the Harden Windows page."));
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

    /// <summary>Removes a link itself, never what it points to.</summary>
    static bool RmLink(string p)
    {
        try { if (Directory.Exists(p)) Directory.Delete(p, false); else File.Delete(p); return true; }
        catch { return false; }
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
        // "_internal" and "uninstall.exe" were parts of earlier versions, but many other programs use the same names:
        // they are only ours when our own list of files says so (or there is no list to ask)
        bool Ours(string name) => rels == null || rels.Any(r => r.Split('\\')[0].Equals(name, StringComparison.OrdinalIgnoreCase));
        foreach (var name in new[] { "_internal", Inst.Staging, Inst.OldFiles }.Where(n => n != "_internal" || Ours(n)))
        {
            var p = System.IO.Path.Combine(f, name);
            if (Directory.Exists(p) && !Inst.IsLinkOrJunction(p) && Inst.IsInside(p, f)) RmTree(p);
        }
        foreach (var name in new[] { Inst.ExeName, Inst.OldUninstaller }.Where(n => n != Inst.OldUninstaller || Ours(n)))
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

    /// <summary>The data folder, when it is one this may delete in: only the real %LOCALAPPDATA%\Ellis, or the test data
    /// folder a sandboxed run was given.</summary>
    static string? OwnDataDir() => Directory.Exists(Inst.DataDirPath) && OwnDataDirProblem() == "" ? Inst.DataDirPath : null;

    /// <summary>Why nothing may be deleted in the data folder, or "".</summary>
    static string OwnDataDirProblem()
    {
        var dd = Inst.DataDirPath;
        if (!Directory.Exists(dd)) return "";
        if (Inst.IsLinkOrJunction(dd)) return $"{dd} is a link to another folder, and the uninstaller never deletes through a link. Your settings, logs and saved copies are still there: delete that folder yourself if you don't want to keep them.";
        if (Inst.Norm(dd) != Inst.Norm(Inst.RealDataDir) && Inst.Sandbox == null) return $"{dd} is not the usual Ellis data folder, so nothing in it was touched. Delete it yourself if you don't want to keep it.";
        return "";
    }

    /// <summary>"Deleted.", or what is still in the data folder.</summary>
    static string Deleted(string dd)
    {
        if (!Directory.Exists(dd)) return "Deleted.";
        List<string> left;
        try { left = Directory.EnumerateFileSystemEntries(dd).Select(p => System.IO.Path.GetFileName(p)).ToList(); }
        catch (Exception e) { Inst.Log("could not look into", dd, e.Message); return $"Deleted as far as Ellis could, but it could not check what is left in {dd}."; }
        if (left.Count == 0) return "Deleted.";
        return $"Deleted, except what is left in {dd}: " + string.Join(", ", left.Take(6)) + (left.Count > 6 ? $" and {left.Count - 6} more." : ".");
    }

    /// <summary>The unpacked engine is program, not data (some 100 MB): it goes also when the data is kept.</summary>
    static void RemoveEngines()
    {
        var dd = OwnDataDir();
        var native = dd == null ? null : System.IO.Path.Combine(dd, "native");
        if (native == null || !Directory.Exists(native) || Inst.IsLinkOrJunction(native)) return;
        Inst.EndEngines(dd!);
        foreach (var d in Directory.GetDirectories(native, "engine-*")) if (!Inst.IsLinkOrJunction(d)) RmTree(d, 4);
    }

    /// <summary>Returns the names of what could not be deleted, the links whose own files stay elsewhere, and why nothing at
    /// all was deleted (or "").</summary>
    static (List<string> failed, List<string> links, string why) RemoveData(bool deleteData, bool deleteQuarantine, bool keepHard, bool keepGate)
    {
        var failed = new List<string>();
        var links = new List<string>();
        if (OwnDataDir() is not { } dd) return (failed, links, OwnDataDirProblem());
        Inst.EndEngines(dd);
        foreach (var p in Directory.EnumerateFileSystemEntries(dd).ToList())
        {
            var low = System.IO.Path.GetFileName(p).ToLowerInvariant();
            if (low == "quarantine")
            {
                if (!deleteQuarantine)
                {
                    // the empty folder that stays after the last file was restored; never recursive: one with files in it stays
                    if (!Inst.IsLinkOrJunction(p)) try { Directory.Delete(p, false); } catch { }
                    continue;
                }
            }
            else if (low == "hardening") { if (keepHard || !deleteData) continue; }
            else if (low.StartsWith("gatekeeper.json", StringComparison.Ordinal) && keepGate) continue;
            else if (!deleteData) continue;
            bool link = Inst.IsLinkOrJunction(p);
            var target = link ? LinkTarget(p) : null;
            bool gone = link ? RmLink(p) : Directory.Exists(p) ? RmTree(p, 4) : RmFile(p, 4);
            if (!gone) { failed.Add(System.IO.Path.GetFileName(p)); Inst.Log("could not delete", p); }
            else if (target != null) links.Add($"{System.IO.Path.GetFileName(p)} was a link; what it pointed to is still in {target}");
        }
        if (!deleteData) RemoveEngines();
        try { Directory.Delete(dd); } catch { }
        return (failed, links, "");
    }

    /// <summary>Where a link leads, when something is there.</summary>
    static string? LinkTarget(string p)
    {
        try
        {
            FileSystemInfo fi = Directory.Exists(p) ? new DirectoryInfo(p) : new FileInfo(p);
            return fi.ResolveLinkTarget(true) is { Exists: true } t ? t.FullName : null;
        }
        catch { return null; }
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
