// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Ellis.Setup;

/// <summary>
/// Shared helpers for Setup and the uninstaller: the C# port of installer/pcommon.py. Everything is per-user (HKCU,
/// %LOCALAPPDATA%, the user's Start menu); nothing needs administrator rights.
///
/// ELLIS_SETUP_SANDBOX=&lt;folder&gt; (tests only) moves every registry key under HKCU\Software\EllisSetupSandbox and every
/// shortcut, tripwire folder and the default install folder into that folder, so Setup can be tested end to end
/// without touching the real Ellis install. The data folder follows ELLIS_DATA_DIR as everywhere else.
/// </summary>
public static class Inst
{
    public const string AppName = "Ellis";
    public const string Publisher = "Riza Karlsen";
    public const string ExeName = "Ellis.exe";
    public const string OldUninstaller = "uninstall.exe";          // the web version's uninstaller (1.6.0 and earlier)
    public const string Manifest = "installed-files.txt";
    public const string Staging = ".setup-staging";
    public const string OldFiles = ".setup-old";
    const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Ellis";
    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string RunValue = "Ellis";
    const string OldRunValue = "Guardian";
    public static readonly string OldName = "Port" + "cullis";       // this app's previous name (v1.0 installs)
    static readonly string OldUninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + OldName;
    const string LnkName = "Ellis.lnk";
    public const string TripName = "!AAA Ellis tripwire - do not edit.docx";
    public static readonly string[] TripFolders = { "Documents", "Desktop", "Pictures", "Music", "Videos" };

    public static string Version { get; } =
        (Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0").Split('+')[0];

    /// <summary>The gemstones the generations are called after, as in updater.py.</summary>
    static readonly Dictionary<int, string> Names = new() { [5] = "Topaz", [6] = "Sapphire", [7] = "Diamond" };

    /// <summary>What a version is called where a person reads it: 5.0.0 is "Topaz 5.0". Up to 1.8.15 it is the number.</summary>
    public static string Called(string? v) =>
        System.Version.TryParse(v, out var n) && n.Build >= 0 && n.Revision < 0 && Names.TryGetValue(n.Major, out var stone)
            ? $"{stone} {n.Major}.{n.Minor}" + (n.Build > 0 ? "." + n.Build : "") : v ?? "";

    public static readonly string? Sandbox = NullIfEmpty(Environment.GetEnvironmentVariable("ELLIS_SETUP_SANDBOX"));
    static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : System.IO.Path.GetFullPath(s);

    /// <summary>The registry path to use: the real one, or its copy under the test sandbox.</summary>
    public static string K(string key) => Sandbox == null ? key : @"Software\EllisSetupSandbox\" + key;

    // ------------------------------------------------------------------ logging
    static StreamWriter? _log;
    public static string LogPath { get; private set; } = "";

    public static void SetLog(string name, bool append = false)
    {
        try
        {
            LogPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), name);
            _log = new StreamWriter(LogPath, append, new UTF8Encoding(false)) { AutoFlush = true };
        }
        catch { _log = null; }
    }

    public static void Log(params object?[] parts)
    {
        var line = DateTime.Now.ToString("HH:mm:ss ", CultureInfo.InvariantCulture) + string.Join(" ", parts.Select(p => p?.ToString() ?? "None"));
        lock (typeof(Inst)) { try { _log?.WriteLine(line); } catch { } }
    }

    // ------------------------------------------------------------------ known folders
    static readonly Dictionary<string, Guid> FolderIds = new()
    {
        ["Desktop"] = new("B4BFCC3A-DB2C-424C-B029-7FE99A87C641"),
        ["Documents"] = new("FDD39AD0-238F-46AF-ADB4-6C85480369C7"),
        ["Pictures"] = new("33E28130-4E1E-4676-835A-98395C3BC3BB"),
        ["Music"] = new("4BD8D571-6D19-48D3-BE97-422220080E43"),
        ["Videos"] = new("18989B1D-99B5-455B-841C-AB7C74E4DDFC"),
        ["Programs"] = new("A77F5D77-2E2B-44C3-A6A2-ABA601054A51"),
        ["LocalAppData"] = new("F1B32785-6FBA-4FCF-9D55-7B8E7F157091"),
        ["RoamingAppData"] = new("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D"),
        ["Profile"] = new("5E6C858F-0E22-4760-9AFE-EA3317B67173"),
        ["UserProgramFiles"] = new("5CD7AEE2-2219-4A67-B85D-6C9CE15660CB"),
    };

    [DllImport("shell32.dll")]
    static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);

    /// <summary>A known folder of this user, always the real one (protected-folder checks use these).</summary>
    public static string? KnownFolder(string name)
    {
        if (SHGetKnownFolderPath(FolderIds[name], 0, IntPtr.Zero, out var p) != 0) return null;
        try { return Marshal.PtrToStringUni(p); }
        finally { Marshal.FreeCoTaskMem(p); }
    }

    public static string LocalAppData() =>
        KnownFolder("LocalAppData") ?? Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    public static string DefaultInstallDir()
    {
        if (Sandbox != null) return System.IO.Path.Combine(Sandbox, "Programs", AppName);
        var b = KnownFolder("UserProgramFiles") ?? System.IO.Path.Combine(LocalAppData(), "Programs");
        return System.IO.Path.Combine(b, AppName);
    }

    /// <summary>%LOCALAPPDATA%\Ellis, or ELLIS_DATA_DIR (the same rule the app uses).</summary>
    public static string DataDirPath => DataDir.Path;
    public static string RealDataDir => System.IO.Path.Combine(LocalAppData(), AppName);

    public static string StartMenuLnk()
    {
        if (Sandbox != null) return System.IO.Path.Combine(Sandbox, "StartMenu", LnkName);
        var b = KnownFolder("Programs") ?? System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Start Menu\Programs");
        return System.IO.Path.Combine(b, LnkName);
    }

    public static string DesktopLnk()
    {
        if (Sandbox != null) return System.IO.Path.Combine(Sandbox, "Desktop", LnkName);
        return System.IO.Path.Combine(KnownFolder("Desktop") ?? Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), LnkName);
    }

    /// <summary>The folders the app puts its tripwire files in (the uninstaller removes them).</summary>
    public static List<string> TripwireDirs()
    {
        var dirs = new List<string>();
        foreach (var name in TripFolders)
        {
            if (Sandbox != null) { dirs.Add(System.IO.Path.Combine(Sandbox, "Profile", name)); continue; }
            var kf = KnownFolder(name);
            if (kf != null) dirs.Add(kf);
            dirs.Add(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), name));
            foreach (var v in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
                if (Environment.GetEnvironmentVariable(v) is { Length: > 0 } od) dirs.Add(System.IO.Path.Combine(od, name));
        }
        return dirs;
    }

    // ------------------------------------------------------------------ path safety
    public static string Norm(string p) => System.IO.Path.GetFullPath(p).TrimEnd('\\', '/').ToLowerInvariant();

    public static bool IsInside(string child, string parent)
    {
        try
        {
            string c = Norm(child), p = Norm(parent);
            return c != p && c.StartsWith(p + "\\", StringComparison.Ordinal);
        }
        catch { return false; }
    }

    /// <summary>Folders that must never be used as (or deleted as) an install folder.</summary>
    public static HashSet<string> ProtectedDirs()
    {
        var o = new HashSet<string>();
        void Add(string? v) { if (string.IsNullOrEmpty(v)) return; if (Regex.IsMatch(v, "^[A-Za-z]:$")) v += "\\"; try { o.Add(Norm(v)); } catch { } }
        foreach (var v in new[] { "SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData",
                     "USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "PUBLIC", "OneDrive", "HOMEDRIVE" })
            Add(Environment.GetEnvironmentVariable(v));
        foreach (var k in FolderIds.Keys) Add(KnownFolder(k));
        Add(System.IO.Path.Combine(LocalAppData(), "Programs"));
        Add(RealDataDir);
        Add(DataDirPath);
        Add(System.IO.Path.GetDirectoryName(Norm(Environment.GetEnvironmentVariable("USERPROFILE") ?? @"C:\Users\x")));
        return o;
    }

    /// <summary>A plain-English reason the folder can't be used, or null if it is fine.</summary>
    public static string? InstallDirProblem(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "Choose a folder.";
        path = path.Trim().Trim('"');
        if (!Regex.IsMatch(path, @"^[A-Za-z]:\\")) return @"Use a full path on a local drive, like C:\Users\you\AppData\Local\Programs\Ellis.";
        if (Regex.IsMatch(path[2..], "[<>\"|?*]")) return "The folder name contains characters Windows does not allow.";
        string n;
        try { n = Norm(path); } catch { return "The folder name contains characters Windows does not allow."; }
        if (n.Length <= 3) return @"Setup will not install into the root of a drive. Add a folder name, such as \Ellis.";
        if (ProtectedDirs().Contains(n)) return @"That is a system or personal folder. Choose a folder of its own, such as ...\Ellis.";
        var win = Norm(Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows");
        if (n.StartsWith(win + "\\", StringComparison.Ordinal)) return "Setup will not install inside the Windows folder.";
        foreach (var v in new[] { "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432" })
            if (Environment.GetEnvironmentVariable(v) is { Length: > 0 } pf && n.StartsWith(Norm(pf) + "\\", StringComparison.Ordinal))
                return "Program Files needs administrator rights. Ellis installs just for you, so pick a folder you own.";
        foreach (var d in new[] { Norm(RealDataDir), Norm(DataDirPath) })
            if (n.StartsWith(d + "\\", StringComparison.Ordinal) || d.StartsWith(n + "\\", StringComparison.Ordinal))
                return "That folder overlaps the Ellis data folder. Choose another one.";
        if (File.Exists(path)) return "A file with that name already exists.";
        bool hasEllis = File.Exists(System.IO.Path.Combine(path, ExeName)) || File.Exists(System.IO.Path.Combine(path, Manifest));
        // the uninstaller never removes through a link, so what is installed there could not be removed again
        if (!hasEllis && Directory.Exists(path) && IsLinkOrJunction(path)) return "That folder is a link to another folder. Choose the folder itself.";
        if (!InOwnProfile(path) && !hasEllis && !VolumeHasPermissions(path))
            return "That drive cannot keep other accounts on this PC from changing the program files. Choose a folder in your own user profile.";
        if (Directory.Exists(path))
        {
            var entries = Directory.EnumerateFileSystemEntries(path).Select(System.IO.Path.GetFileName)
                .Where(e => e != null && !e.Equals(Staging, StringComparison.OrdinalIgnoreCase) && !e.Equals(OldFiles, StringComparison.OrdinalIgnoreCase));
            // the file list: an install an earlier Setup left half-removed can be repaired by installing over it
            if (entries.Any() && !hasEllis) return "That folder already has other files in it. Choose an empty or new folder.";
        }
        return null;
    }

    public static string? NearestExisting(string path)
    {
        try
        {
            var p = System.IO.Path.GetFullPath(path);
            while (!Directory.Exists(p))
            {
                var parent = System.IO.Path.GetDirectoryName(p);
                if (parent == null || parent == p) return null;
                p = parent;
            }
            return p;
        }
        catch { return null; }
    }

    public static long FreeBytes(string path)
    {
        var p = NearestExisting(path);
        try { return p == null ? 0 : new DriveInfo(System.IO.Path.GetPathRoot(p)!).AvailableFreeSpace; }
        catch { return 0; }
    }

    public static bool InOwnProfile(string path)
    {
        var home = Norm(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        try { return home.Length > 3 && Norm(path).StartsWith(home + "\\", StringComparison.Ordinal); } catch { return false; }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetVolumeInformationW(string root, IntPtr name, uint nameLen, IntPtr serial, IntPtr maxComp, out uint flags, IntPtr fs, uint fsLen);

    /// <summary>True when the drive keeps per-file permissions (NTFS, ReFS).</summary>
    public static bool VolumeHasPermissions(string path)
    {
        try
        {
            var root = System.IO.Path.GetPathRoot(System.IO.Path.GetFullPath(path));
            if (root == null || !GetVolumeInformationW(root, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero, out var flags, IntPtr.Zero, 0)) return false;
            return (flags & 0x8) != 0;                          // FILE_PERSISTENT_ACLS
        }
        catch { return false; }
    }

    /// <summary>Windows' own System32 folder, from Windows rather than from %SystemRoot%, which any program could change.</summary>
    public static string System32() => Environment.SystemDirectory;

    /// <summary>
    /// Gives an install folder outside the user's profile permissions of its own: full control for this user, SYSTEM and
    /// Administrators, nothing inherited. Inside the profile nothing is changed. False when it could not be protected.
    /// </summary>
    public static bool LockDown(string folder)
    {
        if (InOwnProfile(folder)) return true;
        var sid = WindowsIdentity.GetCurrent().User?.Value;
        if (sid == null || !VolumeHasPermissions(folder)) return false;
        var (rc, _) = RunHidden(System.IO.Path.Combine(System32(), "icacls.exe"),
            new[] { folder, "/inheritance:r", "/grant:r", $"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F" }, 60);
        return rc == 0;
    }

    public static bool CanWrite(string path)
    {
        var p = NearestExisting(path);
        if (p == null) return false;
        var probe = System.IO.Path.Combine(p, ".ellis-write-test-" + Environment.ProcessId);
        try { File.WriteAllText(probe, "x"); File.Delete(probe); return true; }
        catch { return false; }
    }

    public static bool IsLinkOrJunction(string p)
    {
        try { return (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0; }
        catch { return false; }
    }

    // ------------------------------------------------------------------ manifest
    public static void WriteManifest(string folder, IEnumerable<string> rels)
    {
        var sb = new StringBuilder();
        sb.Append("# Ellis ").Append(Version).Append(" - files written by Setup. The uninstaller removes exactly these.\n");
        foreach (var r in rels.OrderBy(x => x, StringComparer.Ordinal)) sb.Append(r).Append('\n');
        File.WriteAllText(System.IO.Path.Combine(folder, Manifest), sb.ToString(), new UTF8Encoding(false));
    }

    /// <summary>(version or null, relative paths) or (null, null) if there is no manifest.</summary>
    public static (string? ver, List<string>? rels) ReadManifest(string folder)
    {
        string[] lines;
        try { lines = File.ReadAllLines(System.IO.Path.Combine(folder, Manifest)); }
        catch { return (null, null); }
        string? ver = null;
        if (lines.Length > 0 && Regex.Match(lines[0], @"^# Ellis ([\d.]+)") is { Success: true } m) ver = m.Groups[1].Value;
        var rels = new List<string>();
        foreach (var raw in lines.Skip(1))
        {
            var ln = raw.Trim();
            if (ln.Length == 0 || ln.StartsWith('#')) continue;
            var rel = ln.Replace('/', '\\');
            // never follow a path that leaves the install folder
            if (rel.StartsWith('\\') || rel.Contains(':') || rel.Split('\\').Any(s => s == "..") || System.IO.Path.IsPathRooted(rel)) continue;
            rels.Add(rel);
        }
        return (ver, rels);
    }

    /// <summary>Version of an Ellis install in folder, "?" if it is one but unknown, null if it is not.</summary>
    public static string? InstalledVersion(string folder)
    {
        try
        {
            if (!File.Exists(System.IO.Path.Combine(folder, ExeName))) return null;
            var (ver, _) = ReadManifest(folder);
            if (ver != null) return ver;
            var e = ReadUninstallEntry();
            if (e != null && e.TryGetValue("InstallLocation", out var loc) && loc is string l && l != "" && Norm(l) == Norm(folder))
                return e.TryGetValue("DisplayVersion", out var dv) && dv is string s && s != "" ? s : "?";
            return "?";
        }
        catch { return null; }
    }

    /// <summary>True when an installed version is newer than the one this Setup carries (an unknown one is not).</summary>
    public static bool IsNewer(string? installed) =>
        System.Version.TryParse(installed, out var a) && System.Version.TryParse(Version, out var b) && a > b;

    /// <summary>The folder of the Ellis in the Apps entry when it is not the one about to be installed into, or null. There
    /// is one Apps entry, so a second copy would leave the first with no way to remove it: Setup moves Ellis instead.</summary>
    public static string? OtherInstall(string folder) =>
        OtherInstall(folder, ReadUninstallEntry() is { } e && e.TryGetValue("InstallLocation", out var loc) ? loc as string : null);

    public static string? OtherInstall(string folder, string? location)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(location) || Norm(location) == Norm(folder)) return null;
            if (Uninstaller.RefuseReason(location) != null || IsInside(folder, location) || IsInside(location, folder)) return null;
            if (Environment.ProcessPath is { } me && IsInside(me, location)) return null;       // Setup itself runs from there
            return SameFolder(folder, location) ? null : System.IO.Path.GetFullPath(location);
        }
        catch { return null; }
    }

    /// <summary>One folder under two names (a link further up, a mapped drive letter, a short 8.3 name)? A file made in one
    /// shows up in the other. When it can't be tried, the answer is yes: then nothing is removed.</summary>
    static bool SameFolder(string a, string b)
    {
        if (!Directory.Exists(a)) return false;
        var name = ".ellis-same-folder-" + Guid.NewGuid().ToString("N")[..12];
        var probe = System.IO.Path.Combine(a, name);
        try { File.WriteAllText(probe, "x"); return File.Exists(System.IO.Path.Combine(b, name)); }
        catch { return true; }
        finally { try { File.Delete(probe); } catch { } }
    }

    // ------------------------------------------------------------------ registry (HKCU only)
    /// <summary>Folder of this app installed under its previous name, or null. Only trusted when that folder still
    /// holds the old exe and its uninstaller.</summary>
    public static string? OldInstallFolder()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(K(OldUninstallKey));
            if (k?.GetValue("InstallLocation") is string f && f != ""
                && File.Exists(System.IO.Path.Combine(f, OldName + ".exe")) && File.Exists(System.IO.Path.Combine(f, OldUninstaller)))
                return f;
        }
        catch { }
        return null;
    }

    /// <summary>Runs the previous version's own uninstaller quietly (it keeps settings, logs and quarantine) and waits
    /// until its exe is gone.</summary>
    public static bool RetireOldInstall(string folder, int waitS = 120)
    {
        var exe = System.IO.Path.Combine(folder, OldName + ".exe");
        try
        {
            var psi = new ProcessStartInfo(System.IO.Path.Combine(folder, OldUninstaller)) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows" };
            psi.ArgumentList.Add("--quiet");
            Process.Start(psi)?.Dispose();
        }
        catch (Exception e) { Log("old uninstaller did not start:", e.Message); return false; }
        var end = DateTime.UtcNow.AddSeconds(waitS);
        while (DateTime.UtcNow < end)
        {
            if (!File.Exists(exe)) return true;
            Thread.Sleep(500);
        }
        return false;
    }

    public static Dictionary<string, object?>? ReadUninstallEntry()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(K(UninstallKey));
            if (k == null) return null;
            return k.GetValueNames().ToDictionary(n => n, n => k.GetValue(n));
        }
        catch { return null; }
    }

    public static void WriteUninstallEntry(string folder, long sizeKb)
    {
        var exe = System.IO.Path.Combine(folder, ExeName);
        using var k = Registry.CurrentUser.CreateSubKey(K(UninstallKey), true);
        k.SetValue("DisplayName", AppName, RegistryValueKind.String);
        k.SetValue("DisplayVersion", Version, RegistryValueKind.String);
        k.SetValue("Publisher", Publisher, RegistryValueKind.String);
        k.SetValue("DisplayIcon", exe + ",0", RegistryValueKind.String);
        k.SetValue("InstallLocation", folder, RegistryValueKind.String);
        k.SetValue("UninstallString", $"\"{exe}\" --uninstall", RegistryValueKind.String);
        k.SetValue("QuietUninstallString", $"\"{exe}\" --uninstall --quiet", RegistryValueKind.String);
        k.SetValue("EstimatedSize", (int)Math.Min(int.MaxValue, sizeKb), RegistryValueKind.DWord);
        k.SetValue("NoModify", 1, RegistryValueKind.DWord);
        k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        k.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture), RegistryValueKind.String);
        k.SetValue("URLInfoAbout", "", RegistryValueKind.String);
        k.SetValue("Comments", "File-risk scanner, system checker and real-time watch", RegistryValueKind.String);
    }

    public static bool UninstallEntryMatches(string folder)
    {
        var e = ReadUninstallEntry();
        if (e == null) return false;
        if (e.TryGetValue("InstallLocation", out var loc) && loc is string l && l != "") return Norm(l) == Norm(folder);
        return e.TryGetValue("UninstallString", out var u) && u is string us && us.ToLowerInvariant().Contains(Norm(folder));
    }

    public static bool DeleteUninstallEntry()
    {
        try { Registry.CurrentUser.DeleteSubKeyTree(K(UninstallKey), false); return true; }
        catch { return false; }
    }

    public static string? GetRunValue(string name = RunValue)
    {
        try { using var k = Registry.CurrentUser.OpenSubKey(K(RunKey)); return k?.GetValue(name) as string; }
        catch { return null; }
    }

    public static void SetRun(string folder)
    {
        using var k = Registry.CurrentUser.CreateSubKey(K(RunKey), true);
        k.SetValue(RunValue, $"\"{System.IO.Path.Combine(folder, ExeName)}\" --tray", RegistryValueKind.String);
        try { k.DeleteValue(OldRunValue, false); } catch { }        // the old Guardian value goes when this is set
    }

    /// <summary>True when the Run value starts this install's Ellis.exe.</summary>
    public static bool RunIsOurs(string folder) =>
        GetRunValue() is { } v && v.ToLowerInvariant().Replace('/', '\\').Contains(Norm(System.IO.Path.Combine(folder, ExeName)));

    /// <summary>Removes the Run value only when it points at this install's Ellis.exe, or at any Ellis (any: the user
    /// unticked "Start with Windows" while installing to another folder than before).</summary>
    public static bool RemoveRunIfOurs(string folder, bool any = false)
    {
        var v = GetRunValue();
        if (v == null) return false;
        if (!any && !RunIsOurs(folder)) { Log("Run value points elsewhere, left alone:", v); return false; }
        try { using var k = Registry.CurrentUser.OpenSubKey(K(RunKey), true); k?.DeleteValue(RunValue, false); return true; }
        catch { return false; }
    }

    /// <summary>Tells Ellis, once, that "Start with Windows" was unticked here (app.py's setup_start_choice reads and
    /// removes the file). Without it Ellis, whose own setting is still on, would put the start-up entry back.</summary>
    public static void NoteStartOff()
    {
        try
        {
            Directory.CreateDirectory(DataDirPath);
            File.WriteAllText(StartOffNote, "\"Start with Windows\" was unticked in Setup.\r\n");
        }
        catch (Exception e) { Log("could not note the start-up choice:", e.Message); }
    }

    static string StartOffNote => System.IO.Path.Combine(DataDirPath, "start-with-windows.off");

    /// <summary>True when the settings already on this computer say that Ellis starts with Windows.</summary>
    public static bool SavedStart()
    {
        if (File.Exists(StartOffNote)) return false;            // unticked in Setup, and Ellis has not been open since
        try { return JsonNode.Parse(File.ReadAllText(System.IO.Path.Combine(DataDirPath, "settings.json")))?["start_with_windows"] is JsonValue v && v.TryGetValue(out bool on) && on; }
        catch { return false; }
    }

    /// <summary>Removes the 'Ellis' notification sender (HKCU\Software\Classes\AppUserModelId\Ellis.Protection).</summary>
    public static bool RemoveNotificationSender()
    {
        try { Registry.CurrentUser.DeleteSubKeyTree(K(@"Software\Classes\AppUserModelId\Ellis.Protection"), false); return true; }
        catch { return false; }
    }

    /// <summary>Removes "Scan with Ellis" from Explorer's menus when it points at this install.</summary>
    public static int RemoveExplorerMenuIfOurs(string folder)
    {
        var exe = Norm(System.IO.Path.Combine(folder, ExeName));
        int removed = 0;
        foreach (var key in new[] { @"Software\Classes\*\shell\EllisScan", @"Software\Classes\Directory\shell\EllisScan", @"Software\Classes\Drive\shell\EllisScan" })
        {
            string? cmd;
            try { using var h = Registry.CurrentUser.OpenSubKey(K(key + @"\command")); cmd = h?.GetValue("") as string; }
            catch { continue; }
            if (cmd == null) continue;
            if (!cmd.ToLowerInvariant().Replace('/', '\\').Contains(exe)) { Log("Explorer menu points elsewhere, left alone:", cmd); continue; }
            try { Registry.CurrentUser.DeleteSubKeyTree(K(key), false); } catch { }
            removed++;
        }
        return removed;
    }

    // ------------------------------------------------------------------ shortcuts
    // Windows' own shortcut object. Windows Script Host's can't store a path with letters outside the PC's code page, and
    // is not there at all when Script Host is switched off (which Ellis's own hardening offers).
    [ComImport, Guid("00021401-0000-0000-C000-000000000046")] class ShellLink { }

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder file, int max, IntPtr findData, uint flags);
        void GetIDList(out IntPtr pidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int max);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder dir, int max);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string dir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder args, int max);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string args);
        void GetHotkey(out ushort key);
        void SetHotkey(ushort key);
        void GetShowCmd(out int cmd);
        void SetShowCmd(int cmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int max, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string path, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
        void Resolve(IntPtr hwnd, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string file);
    }

    /// <summary>Creates .lnk files for folder\Ellis.exe. One that fails does not stop the others; true when all were made.</summary>
    public static bool CreateShortcuts(string folder, IEnumerable<string> lnks)
    {
        var list = lnks.ToList();
        if (list.Count == 0) return true;
        var exe = System.IO.Path.Combine(folder, ExeName);
        bool all = true;
        foreach (var p in list)
        {
            object? l = null;
            try
            {
                Directory.CreateDirectory(System.IO.Path.GetDirectoryName(p)!);
                l = new ShellLink();
                var s = (IShellLinkW)l;
                s.SetPath(exe);
                s.SetWorkingDirectory(folder);
                s.SetIconLocation(exe, 0);
                s.SetDescription("Scan files, check Windows and watch for threats");
                ((System.Runtime.InteropServices.ComTypes.IPersistFile)l).Save(p, true);
                Log("made", p);
            }
            catch (Exception e) { all = false; Log("shortcut failed", p, e.Message); }
            finally { if (l != null) Marshal.FinalReleaseComObject(l); }
        }
        return all;
    }

    static string? ShortcutTarget(string lnk)
    {
        object? l = null;
        try
        {
            l = new ShellLink();
            ((System.Runtime.InteropServices.ComTypes.IPersistFile)l).Load(lnk, 0);                // to read, never to repair
            var sb = new StringBuilder(4096);
            ((IShellLinkW)l).GetPath(sb, sb.Capacity, IntPtr.Zero, 0);
            return sb.ToString();
        }
        catch { return null; }
        finally { if (l != null) Marshal.FinalReleaseComObject(l); }
    }

    /// <summary>Deletes .lnk files only when their target is inside this install folder.</summary>
    public static List<string> RemoveShortcutsIfOurs(string folder, IEnumerable<string> lnks)
    {
        var removed = new List<string>();
        foreach (var p in lnks.Where(File.Exists))
        {
            var target = ShortcutTarget(p);
            if (!string.IsNullOrEmpty(target) && IsInside(target, folder))
            {
                try { File.Delete(p); removed.Add(p); }
                catch (Exception e) { Log("could not remove shortcut", p, e.Message); }
            }
            else Log("shortcut points elsewhere, left alone:", p, "->", target);
        }
        return removed;
    }

    // ------------------------------------------------------------------ processes
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder buf, ref uint size);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    const uint PROCESS_TERMINATE = 0x0001, PROCESS_QUERY_LIMITED_INFORMATION = 0x1000, SYNCHRONIZE = 0x00100000;

    static string? ImagePath(int pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(32768);
            uint n = 32768;
            return QueryFullProcessImageNameW(h, 0, sb, ref n) ? sb.ToString() : null;
        }
        finally { CloseHandle(h); }
    }

    /// <summary>PIDs whose image is exactly folder\exe.</summary>
    public static List<int> FindRunning(string folder, string exe = ExeName)
    {
        var want = Norm(System.IO.Path.Combine(folder, exe));
        var me = Environment.ProcessId;
        var o = new List<int>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id is 0 or 4 || p.Id == me) continue;
                var path = ImagePath(p.Id);
                if (path != null && Norm(path) == want) o.Add(p.Id);
            }
        }
        return o;
    }

    /// <summary>Ends only folder\exe processes. True when none are left.</summary>
    public static bool TerminateRunning(string folder, string exe = ExeName, uint waitMs = 5000)
    {
        var want = Norm(System.IO.Path.Combine(folder, exe));
        foreach (var pid in FindRunning(folder, exe))
        {
            var h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) continue;
            try
            {
                var p = ImagePath(pid);                         // re-check right before acting
                if (p != null && Norm(p) == want)
                {
                    Log("ending", exe, "pid", pid);
                    TerminateProcess(h, 0);
                    WaitForSingleObject(h, waitMs);
                }
            }
            finally { CloseHandle(h); }
        }
        return FindRunning(folder, exe).Count == 0;
    }

    /// <summary>Engines unpacked by this data folder's Ellis (&lt;data&gt;\native\engine-*\ellis-engine.exe): ended
    /// before the data folder is deleted. They normally stop by themselves once Ellis.exe is gone.</summary>
    public static void EndEngines(string dataDir)
    {
        var native = System.IO.Path.Combine(dataDir, "native");
        if (!Directory.Exists(native)) return;
        foreach (var d in Directory.GetDirectories(native, "engine-*"))
            if (FindRunning(d, "ellis-engine.exe").Count > 0 && !SpinWait(() => FindRunning(d, "ellis-engine.exe").Count == 0, 4000))
                TerminateRunning(d, "ellis-engine.exe");
    }

    public static bool SpinWait(Func<bool> ok, int ms)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < end) { if (ok()) return true; Thread.Sleep(150); }
        return ok();
    }

    public static void WaitForPid(int pid, int ms)
    {
        var h = OpenProcess(SYNCHRONIZE, false, pid);
        if (h == IntPtr.Zero) return;
        WaitForSingleObject(h, (uint)ms);
        CloseHandle(h);
    }

    /// <summary>Starts a program on its own (not tied to this process), from a fixed working folder.</summary>
    public static void LaunchDetached(string exe, string cwd, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = cwd };
        foreach (var a in args) psi.ArgumentList.Add(a);
        // a test sandbox's settings must not leak into the real Ellis it starts, and the reverse
        foreach (var v in new[] { "ELLIS_UI_EXE", "PYTHONDONTWRITEBYTECODE" }) psi.Environment.Remove(v);
        Process.Start(psi)?.Dispose();
    }

    // ------------------------------------------------------------------ administrator rights
    [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr token, int cls, out int value, int size, out int needed);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("user32.dll")] static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int pid);

    /// <summary>True when this process was started with "Run as administrator" (it has the full one of two tokens). On a
    /// PC without UAC there is only one kind, and starting a program from here is the same as starting it by hand.</summary>
    public static bool RunAsAdmin()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out var t)) return false;
        try { return GetTokenInformation(t, 18, out int type, 4, out _) && type == 2; }      // TokenElevationTypeFull
        finally { CloseHandle(t); }
    }

    /// <summary>True when the desktop belongs to somebody else: an ordinary account that typed an administrator's
    /// password. Setup would then install into the administrator's profile, not into theirs.</summary>
    public static bool OtherAccount()
    {
        if (GetShellWindow() is var w && w == IntPtr.Zero) return false;
        GetWindowThreadProcessId(w, out int pid);
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return false;
        try
        {
            if (!OpenProcessToken(h, 0x0008, out var t)) return false;
            try
            {
                using var desk = new System.Security.Principal.WindowsIdentity(t);
                using var me = System.Security.Principal.WindowsIdentity.GetCurrent();
                return desk.User != null && me.User != null && desk.User != me.User;
            }
            finally { CloseHandle(t); }
        }
        catch { return false; }
        finally { CloseHandle(h); }
    }

    /// <summary>Has the desktop (Explorer) start a program, so it runs with the user's ordinary rights and not with the
    /// administrator rights of this process. Microsoft's documented way: the desktop window's own ShellExecute.</summary>
    public static bool LaunchFromDesktop(string exe, string cwd, string args = "", int show = 1)
    {
        try
        {
            var type = Type.GetTypeFromCLSID(new Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39"));          // ShellWindows
            dynamic windows = Activator.CreateInstance(type!)!;
            object desktop = 0, none = Type.Missing;
            dynamic? view = windows.FindWindowSW(ref desktop, ref none, 8, out int _, 1);                // SWC_DESKTOP, SWFO_NEEDDISPATCH
            if (view == null) return false;
            view.Document.Application.ShellExecute(exe, args, cwd, "open", show);
            return true;
        }
        catch (Exception e) { Log("could not start through the desktop:", e.Message); return false; }
    }

    public static (int rc, string output) RunHidden(string exe, IEnumerable<string> args, int timeoutS)
    {
        try
        {
            var psi = new ProcessStartInfo(exe)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = System32(),
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutS * 1000)) { try { p.Kill(true); } catch { } return (-1, "timed out"); }
            return (p.ExitCode, o.Result + e.Result);
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }

    // ------------------------------------------------------------------ misc
    public static string FmtSize(long n)
    {
        if (n >= 1L << 30) return (n / (double)(1L << 30)).ToString("0.0", CultureInfo.InvariantCulture) + " GB";
        if (n >= 1L << 20) return Math.Round(n / (double)(1L << 20)).ToString(CultureInfo.InvariantCulture) + " MB";
        return Math.Max(1, n / 1024).ToString(CultureInfo.InvariantCulture) + " KB";
    }

    /// <summary>Holds a named mutex for the life of the process. False if another copy has it, also one that runs as
    /// administrator (its mutex may not be opened from here).</summary>
    public static bool SingleInstance(string name)
    {
        try
        {
            var m = new Mutex(false, @"Local\" + name + (Sandbox == null ? "" : ".sandbox"), out bool created);
            _mutexes.Add(m);
            return created;
        }
        catch (UnauthorizedAccessException) { return false; }
    }
    static readonly List<Mutex> _mutexes = new();

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SetCurrentProcessExplicitAppUserModelID(string id);
    public static void SetAppId(string id) { try { SetCurrentProcessExplicitAppUserModelID(id); } catch { } }
}
