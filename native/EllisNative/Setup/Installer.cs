// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Text;

namespace Ellis.Setup;

public sealed class TaskItem
{
    public string Key = "", Label = "", State = "wait";       // wait | run | ok | skip | bad
}

/// <summary>A snapshot of Setup's or the uninstaller's progress, read by the window a few times a second.</summary>
public sealed class Progress
{
    public string State = "idle";                              // idle | running | done | error
    public long Done, Total;
    public int Files, FilesTotal;
    public string File = "", Error = "";
    public List<TaskItem> Tasks = new();
    public List<(string, string)> Summary = new();
    public List<string> Notes = new();                         // what did not work although Ellis is installed
}

/// <summary>
/// installer/setup.py's Installer. The program Setup installs is this very exe: Ellis-Setup-&lt;version&gt;.exe is
/// Ellis.exe under another name, so the payload is one file, copied to &lt;folder&gt;\Ellis.exe. Steps and safety are
/// unchanged: unpack into a staging folder, swap the old version out and the new one in (or change nothing), then
/// the Apps entry, shortcuts and start-up entry, all per-user.
/// </summary>
public sealed class Installer
{
    readonly object _lock = new();
    readonly Progress _p = new();
    public readonly string Payload;
    public readonly long Total;
    /// <summary>The folder of an Ellis this install closed, and whether the new version is in place already: what the
    /// wizard needs to know when the rest fails.</summary>
    public string? ClosedIn { get; private set; }
    public bool Placed { get; private set; }

    public Installer(string? payload = null)
    {
        Payload = payload ?? Environment.ProcessPath ?? "";
        try { Total = new FileInfo(Payload).Length; } catch { Total = 0; }
    }

    /// <summary>What the scanning engine takes in the user's profile once Ellis has unpacked it (0 when unknown).</summary>
    public static long EngineSize()
    {
        try { return EngineInfo.Load().Files.Values.Sum(); }
        catch { return 0; }
    }

    /// <summary>Is there room for the engine too, on the drive the data folder is on? True when that cannot be told.</summary>
    bool EngineFits(string folder)
    {
        try
        {
            var info = EngineInfo.Load();
            if (Directory.Exists(System.IO.Path.Combine(Inst.DataDirPath, "native", "engine-" + info.Hash[..12]))) return true;
            bool same = string.Equals(System.IO.Path.GetPathRoot(System.IO.Path.GetFullPath(Inst.DataDirPath)), System.IO.Path.GetPathRoot(folder), StringComparison.OrdinalIgnoreCase);
            return Room(Inst.FreeBytes(Inst.DataDirPath), info.Files.Values.Sum(), same ? Total : 0);
        }
        catch { return true; }
    }

    /// <summary>free: 0 when Windows did not say. program: 0 when it goes to another drive.</summary>
    public static bool Room(long free, long engine, long program) => free <= 0 || free >= engine + program + 16L * 1024 * 1024;

    void Task(string key, string state) { lock (_lock) foreach (var t in _p.Tasks) if (t.Key == key) t.State = state; }

    void Note(string text) { lock (_lock) _p.Notes.Add(text); }

    bool Close(string folder)
    {
        if (Inst.FindRunning(folder).Count == 0) return true;
        ClosedIn ??= folder;
        return Inst.TerminateRunning(folder);
    }

    /// <summary>Takes away the copy of Ellis in the folder it was in before: its program files, its shortcuts, its
    /// right-click entry and its start-up entry. Settings, logs and quarantine are shared, and stay.</summary>
    public static bool RemoveOther(string folder)
    {
        Inst.RemoveRunIfOurs(folder);
        Inst.RemoveExplorerMenuIfOurs(folder);
        Inst.RemoveShortcutsIfOurs(folder, new[] { Inst.StartMenuLnk(), Inst.DesktopLnk() });
        var un = new Uninstaller(folder, filesOnly: true);
        bool gone = un.Run();
        Inst.Log("earlier copy in", folder, gone ? "removed" : "NOT removed: " + un.Snapshot().Error);
        return gone;
    }

    public Progress Snapshot()
    {
        lock (_lock)
            return new Progress
            {
                State = _p.State, Done = _p.Done, Total = _p.Total, Files = _p.Files, FilesTotal = _p.FilesTotal, File = _p.File,
                Error = _p.Error, Tasks = _p.Tasks.Select(t => new TaskItem { Key = t.Key, Label = t.Label, State = t.State }).ToList(),
                Notes = _p.Notes.ToList(),
            };
    }

    public bool Run(string folder, bool startMenu = true, bool desktop = false, bool autostart = false, bool register = true, bool startOff = false)
    {
        folder = System.IO.Path.GetFullPath(folder.Trim().Trim('"'));
        var tasks = new List<TaskItem> { new() { Key = "copy", Label = "Copy program files" } };
        var old = register ? Inst.OldInstallFolder() : null;
        if (old != null) tasks.Add(new() { Key = "old", Label = "Remove the old " + Inst.OldName + " version (keeps your data)" });
        var other = register ? Inst.OtherInstall(folder) : null;       // read before the Apps entry is written over
        if (register)
        {
            tasks.Add(new() { Key = "reg", Label = "Add to Apps in Settings" });
            if (other != null) tasks.Add(new() { Key = "other", Label = "Remove Ellis from its earlier folder (keeps your data)" });
            tasks.Add(new() { Key = "lnk", Label = "Create shortcuts" });
            tasks.Add(new() { Key = "run", Label = "Start with Windows" });
        }
        lock (_lock)
        {
            if (_p.State == "running") return false;                 // two at once would clear each other's staging folder
            _p.State = "running"; _p.Done = 0; _p.Total = Total; _p.Files = 0; _p.FilesTotal = 1; _p.Tasks = tasks; _p.Error = ""; _p.File = ""; _p.Notes.Clear();
        }
        ClosedIn = null; Placed = false;
        Inst.Log("install to", folder, $"start_menu={startMenu} desktop={desktop} autostart={autostart} register={register}");
        bool created = false;
        var staging = System.IO.Path.Combine(folder, Inst.Staging);
        try
        {
            if (Total <= 0 || !File.Exists(Payload)) throw new SetupError("This copy of Setup is damaged (its program file is missing). Download it again.");
            if (Inst.InstallDirProblem(folder) is { } problem) throw new SetupError(problem);
            if (Inst.FreeBytes(folder) < Total + 16L * 1024 * 1024) throw new SetupError($"Not enough free space. Ellis needs {Inst.FmtSize(Total)}.");
            // The first start unpacks the engine into the data folder. Without room for it the old version would be gone and the new one
            // could not start: then there is no protection at all. (The engine of this version may be there already: a repair.)
            if (register && Total > 0 && !EngineFits(folder)) throw new SetupError($"Not enough free space. Ellis needs {Inst.FmtSize(Total + EngineSize())}.");
            if (!Close(folder))
                throw new SetupError("Ellis is still running from this folder and could not be closed. Quit it from its tray icon and try again.");
            Task("copy", "run");
            if (!Directory.Exists(folder)) { Directory.CreateDirectory(folder); created = true; }
            if (!Inst.CanWrite(folder)) throw new SetupError("Setup cannot write to that folder. Choose a folder in your own user profile.");
            // Outside your own profile a new folder inherits its permissions, which usually let every account on the PC
            // change the program Ellis starts at sign-in. Close it to everyone else.
            if (!Inst.LockDown(folder))
            {
                Inst.Log("could not restrict access to", folder);
                if (created) throw new SetupError("Setup could not keep other accounts on this PC out of that folder. Choose a folder in your own user profile.");
            }

            // 1. into a staging folder, so a failure leaves any existing install untouched
            if (Directory.Exists(staging)) Remove(staging);
            Directory.CreateDirectory(staging);
            var rels = Extract(staging);

            // 2. swap: the previous version moves aside, the new one moves in, and only then is the old one deleted
            if (!Close(folder))
                throw new SetupError("Ellis started again and could not be closed. Quit it from its tray icon and try again.");
            SwapIn(folder, staging);
            Placed = true;
            // From here on the new version is in place: a leftover folder or a scanner holding the file list must not turn
            // that into "the install failed".
            try { Directory.Delete(staging); } catch (Exception x) { Inst.Log("staging folder left behind:", x.Message); }
            try { Retry(() => Inst.WriteManifest(folder, rels)); } catch (Exception x) { Inst.Log("could not write the file list:", x.Message); }
            long sizeKb = rels.Sum(r => SizeOf(System.IO.Path.Combine(folder, r))) / 1024;
            Task("copy", "ok");
            Inst.Log("copied", rels.Count, "files,", sizeKb, "KB");

            // 3. the same app under its previous name: its own quiet uninstaller removes it, data stays
            if (old != null)
            {
                Task("old", "run");
                bool gone = Inst.RetireOldInstall(old);
                Inst.Log("old install", old, gone ? "removed" : "NOT removed");
                Task("old", gone ? "ok" : "bad");
            }

            // 4. Windows integration (HKCU only)
            if (register)
            {
                Task("reg", "run");
                Inst.WriteUninstallEntry(folder, sizeKb);
                Task("reg", "ok");

                if (other != null)
                {
                    Task("other", "run");
                    Close(other);
                    bool gone = RemoveOther(other);             // also when it still runs: then at least nothing starts it again
                    Task("other", gone ? "ok" : "bad");
                    if (!gone) Note($"The earlier copy of Ellis in {other} could not be removed. Restart the PC, then delete that folder yourself if nothing of yours is in it.");
                }

                Task("lnk", "run");
                var want = new List<string>(); var drop = new List<string>();
                (startMenu ? want : drop).Add(Inst.StartMenuLnk());
                (desktop ? want : drop).Add(Inst.DesktopLnk());
                Inst.RemoveShortcutsIfOurs(folder, drop);
                bool ok = Inst.CreateShortcuts(folder, want);
                Task("lnk", want.Count == 0 ? "skip" : ok ? "ok" : "bad");
                if (!ok) Note($"A shortcut could not be made. You can start Ellis from {System.IO.Path.Combine(folder, Inst.ExeName)}.");

                Task("run", "run");
                if (autostart) { Inst.SetRun(folder); Task("run", "ok"); }
                else
                {
                    Inst.RemoveRunIfOurs(folder, any: startOff);
                    if (startOff) Inst.NoteStartOff();
                    Task("run", "skip");
                }
            }
            lock (_lock) { _p.State = "done"; _p.File = ""; _p.Done = Total; }
            Inst.Log("done");
            return true;
        }
        catch (Exception e)
        {
            Inst.Log("FAILED:", e.ToString());
            var msg = e is SetupError ? e.Message : Plain(e);
            try
            {
                if (Directory.Exists(staging)) Remove(staging);
                if (created && Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any()) Directory.Delete(folder);
            }
            catch { }
            lock (_lock)
            {
                foreach (var t in _p.Tasks) if (t.State == "run") t.State = "bad";
                _p.State = "error"; _p.Error = msg;
            }
            return false;
        }
    }

    /// <summary>The payload is this exe: copied to staging\Ellis.exe in 1 MB steps for the progress bar.</summary>
    List<string> Extract(string dest)
    {
        var outPath = System.IO.Path.Combine(dest, Inst.ExeName);
        lock (_lock) _p.File = Inst.ExeName;
        using (var src = new FileStream(Payload, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
        using (var dst = new FileStream(outPath, FileMode.CreateNew, FileAccess.Write))
        {
            var buf = new byte[1 << 20];
            int n;
            while ((n = src.Read(buf, 0, buf.Length)) > 0)
            {
                dst.Write(buf, 0, n);
                lock (_lock) _p.Done += n;
            }
            dst.Flush(true);          // really on the disk before the version it replaces is deleted
        }
        if (new FileInfo(outPath).Length != Total) throw new SetupError("The program file was not copied completely. Check the disk and try again.");
        lock (_lock) _p.Files = 1;
        return new List<string> { Inst.ExeName };
    }

    /// <summary>Top-level names in the install folder that belong to the version being replaced: the fixed ones, the first
    /// part of each path in its file list, and whatever the new version is about to put in the same place. Only plain
    /// names inside the folder: a file list is never trusted to point anywhere else.</summary>
    static List<string> PreviousNames(string folder, string staging)
    {
        var names = new HashSet<string>(Directory.EnumerateFileSystemEntries(staging).Select(System.IO.Path.GetFileName)!, StringComparer.OrdinalIgnoreCase);
        if (File.Exists(System.IO.Path.Combine(folder, Inst.ExeName)) || File.Exists(System.IO.Path.Combine(folder, Inst.Manifest)))
        {
            foreach (var n in new[] { Inst.ExeName, Inst.Manifest }) names.Add(n);
            // "_internal" and "uninstall.exe" are names many programs use: only what our own list names is ours
            if (Inst.ReadManifest(folder).rels is { } rels) foreach (var rel in rels) names.Add(rel.Split('\\')[0]);
            else foreach (var n in new[] { "_internal", Inst.OldUninstaller }) names.Add(n);
        }
        return names.Where(n => n.Length > 0 && n != "." && n != ".." && !n.Contains(':') && !n.Contains('\\') && !n.Contains('/')
                                && !n.Equals(Inst.Staging, StringComparison.OrdinalIgnoreCase) && !n.Equals(Inst.OldFiles, StringComparison.OrdinalIgnoreCase)
                                && Exists(System.IO.Path.Combine(folder, n)))
                    .OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
    }

    static bool Exists(string p) => File.Exists(p) || Directory.Exists(p);

    /// <summary>
    /// Replaces the installed version with the one in staging, or changes nothing. The old files are moved into a holding
    /// folder (moving a folder fails as a whole if anything inside is in use), the new ones moved in, and the old ones
    /// deleted last. Any failure puts everything back as it was, also a new Ellis.exe that is gone again (another
    /// antivirus may take a program it does not know).
    /// </summary>
    public static void SwapIn(string folder, string staging)
    {
        void MustBeIn(string dir)
        {
            if (!File.Exists(System.IO.Path.Combine(dir, Inst.ExeName)))
                throw new SetupError("The new Ellis.exe disappeared while Setup was installing it. Another antivirus may have removed it: look there, then open Setup again.");
        }
        MustBeIn(staging);
        var old = System.IO.Path.Combine(folder, Inst.OldFiles);
        if (Exists(old)) Remove(old);
        Directory.CreateDirectory(old);
        var names = PreviousNames(folder, staging);
        names = names.OrderBy(n => n.Equals(Inst.ExeName, StringComparison.OrdinalIgnoreCase)).ToList();   // Ellis.exe leaves last, comes back first
        var moved = new List<string>(); var placed = new List<string>();
        try
        {
            foreach (var n in names) { Retry(() => Move(System.IO.Path.Combine(folder, n), System.IO.Path.Combine(old, n))); moved.Add(n); }
            foreach (var e in Directory.EnumerateFileSystemEntries(staging).Select(System.IO.Path.GetFileName).ToList())
            { Retry(() => Move(System.IO.Path.Combine(staging, e!), System.IO.Path.Combine(folder, e!))); placed.Add(e!); }
            MustBeIn(folder);
        }
        catch
        {
            Inst.Log("swap failed; putting the previous version back");
            foreach (var e in placed.Where(e => Exists(System.IO.Path.Combine(folder, e))))
                try { Retry(() => Move(System.IO.Path.Combine(folder, e), System.IO.Path.Combine(staging, e))); } catch (Exception x) { Inst.Log("could not take back", e, x.Message); }
            foreach (var n in Enumerable.Reverse(moved))
                try { Retry(() => Move(System.IO.Path.Combine(old, n), System.IO.Path.Combine(folder, n))); } catch (Exception x) { Inst.Log("could not put back", n, x.Message); }
            try { Directory.Delete(old); } catch { }
            throw;
        }
        try { Remove(old); }
        catch (Exception x) { Inst.Log("old files not fully removed:", x.Message); }   // removed by the next Setup or the uninstaller
    }

    static void Move(string a, string b)
    {
        if (Directory.Exists(a) && (File.GetAttributes(a) & FileAttributes.ReparsePoint) == 0) Directory.Move(a, b);
        else File.Move(a, b);
    }

    static long SizeOf(string p) { try { return new FileInfo(p).Length; } catch { return 0; } }

    static void Retry(Action a, int tries = 12, int delayMs = 250)
    {
        for (int i = 0; ; i++)
        {
            try { a(); return; }
            catch (Exception e) when ((e is UnauthorizedAccessException || e is IOException) && i < tries - 1) { Thread.Sleep(delayMs); }
        }
    }

    /// <summary>Deletes a file or a folder tree (read-only flags cleared; links are removed, never followed).</summary>
    public static void Remove(string p)
    {
        Retry(() =>
        {
            if (Directory.Exists(p) && (File.GetAttributes(p) & FileAttributes.ReparsePoint) == 0) DeleteTree(p);
            else if (Exists(p)) { File.SetAttributes(p, FileAttributes.Normal); if (Directory.Exists(p)) Directory.Delete(p); else File.Delete(p); }
        });
    }

    static void DeleteTree(string dir)
    {
        foreach (var e in new DirectoryInfo(dir).EnumerateFileSystemInfos())
        {
            if (e is DirectoryInfo d && (d.Attributes & FileAttributes.ReparsePoint) == 0) DeleteTree(d.FullName);
            else { e.Attributes = FileAttributes.Normal; e.Delete(); }
        }
        new DirectoryInfo(dir) { Attributes = FileAttributes.Directory }.Delete();
    }

    static string Plain(Exception e)
    {
        if (e is UnauthorizedAccessException) return $"A file is in use or access was denied ({e.Message}). Close Ellis and try again.";
        if (e is IOException io && (io.HResult & 0xFFFF) == 112) return "The disk is full.";
        if (e is IOException) return $"A file is in use ({e.Message}). Close Ellis and try again.";
        return $"{e.GetType().Name}: {e.Message}";
    }
}

public sealed class SetupError : Exception { public SetupError(string m) : base(m) { } }
