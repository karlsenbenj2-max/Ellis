// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace Ellis.Engine;

/// <summary>
/// Runs the Ellis engine (the same Python engine as the web version, see engine\engine_host.py) as a hidden child
/// process and talks to it in JSON lines over its standard input and output. Every engine method returns JSON and
/// never throws; a call that cannot be made returns {"ok": false, "error": ...} like the web page's call() did.
/// </summary>
public sealed class EngineClient : IDisposable
{
    public static EngineClient Instance { get; private set; } = null!;

    readonly object _lock = new();
    readonly Dictionary<long, TaskCompletionSource<JsonNode?>> _pending = new();
    long _next;
    Process? _proc;
    StreamWriter? _in;
    string _dir = "";
    bool _heard, _quit;

    /// <summary>{"ui": ...} messages: show, hide, quit, tray, hello, already_running.</summary>
    public event Action<JsonObject>? UiMessage;
    /// <summary>A file dialog the engine needs (export, import, pick files). Return the chosen paths, or null.</summary>
    public Func<JsonObject, string[]?>? DialogHandler;
    /// <summary>The engine process ended (crash or quit).</summary>
    public event Action<int>? Exited;

    public string AppDir { get; private set; } = DataDir.Path;
    public bool Running => _proc is { HasExited: false };
    int _working;
    /// <summary>The engine is doing something the window asked for, such as moving a file to quarantine.</summary>
    public bool Busy => Volatile.Read(ref _working) > 0;

    public EngineClient() { Instance = this; Starter = Start; }

    /// <summary>Starts a new engine after the last one ended by itself. Nothing that was asked of the old one is asked again.</summary>
    public void StartAgain(bool watching)
    {
        _heard = false;
        Starter(watching);
    }
    /// <summary>Tests start a stand-in here.</summary>
    public Action<bool> Starter;

    /// <summary>Unpacks the embedded engine once per build into %LOCALAPPDATA%\Ellis\native\engine-HASH and starts it.</summary>
    public void Start(bool trayMode)
    {
        var dir = _dir = Unpack();
        var exe = System.IO.Path.Combine(dir, "ellis-engine.exe");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardInputEncoding = new UTF8Encoding(false),
            WorkingDirectory = dir,
        };
        psi.ArgumentList.Add("-X");
        psi.ArgumentList.Add("utf8");
        psi.ArgumentList.Add(System.IO.Path.Combine(dir, "app", "engine_host.py"));
        if (trayMode) psi.ArgumentList.Add("--tray");
        psi.Environment["ELLIS_UI_EXE"] = Environment.ProcessPath ?? "";
        psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        psi.Environment.Remove("ELLIS_OWN_TEXT");
        try { psi.Environment["ELLIS_OWN_TEXT"] = EngineInfo.Load().OwnText; }
        catch { /* without the list, the engine's own files are scanned like any other */ }
        _proc = Process.Start(psi) ?? throw new InvalidOperationException("The Ellis engine did not start.");
        _in = _proc.StandardInput;
        _in.AutoFlush = true;
        var p = _proc;
        new Thread(() => ReadLoop(p)) { IsBackground = true, Name = "engine-out" }.Start();
        new Thread(() => DrainErr(p)) { IsBackground = true, Name = "engine-err" }.Start();
    }

    /// <summary>What to tell when the engine did not start. Windows' own words for a program it blocks ("An Application
    /// Control policy has blocked this file") say neither what does that nor that nothing is being watched now.</summary>
    public static string WhyNoStart(Exception e) => e is System.ComponentModel.Win32Exception { NativeErrorCode: 1260 or 4551 or (>= 4556 and <= 4559) or (>= 4580 and <= 4583) }
        ? "Windows blocked a part of Ellis, so Ellis is not protecting this PC.\n\nSmart App Control, or a rule set by whoever manages this PC, "
          + "only lets programs run that it knows. If this PC is offline, connect it and open Ellis again: Windows asks Microsoft about each program. "
          + "Otherwise look for a newer version of Ellis. Do not turn that protection off for Ellis, and keep Microsoft Defender on."
        : "Ellis could not start its engine, so it is not protecting this PC:\n\n" + e.Message;

    public static string Unpack() => UnpackTo(EngineInfo.Load(), EngineInfo.Zip, System.IO.Path.Combine(DataDir.Path, "native"));

    /// <summary>One process at a time: two Ellis starts right after an install each deleted the other's half-made folder.
    /// An engine folder that is there but no longer whole (a file removed by a cleaner or an antivirus, or lost in a
    /// power cut) is made again; before, every later start failed and reinstalling did not help.</summary>
    public static string UnpackTo(EngineInfo info, Func<Stream> open, string root)
    {
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(System.IO.Path.GetFullPath(root).ToLowerInvariant())))[..16];
        using var gate = new Mutex(false, @"Local\Ellis.Unpack." + key);
        bool mine = false;
        try
        {
            try { mine = gate.WaitOne(TimeSpan.FromMinutes(2)); }
            catch (AbandonedMutexException) { mine = true; }            // the other start was ended half-way: carry on
            if (!mine) throw new TimeoutException("Another start of Ellis is still preparing its files. Try again in a minute.");
            return UnpackLocked(info, open, root);
        }
        finally { if (mine) gate.ReleaseMutex(); }
    }

    static string UnpackLocked(EngineInfo info, Func<Stream> open, string root)
    {
        var hash = info.Hash[..12];
        var dir = System.IO.Path.Combine(root, "engine-" + hash);
        if (File.Exists(System.IO.Path.Combine(dir, ".complete")) && Whole(info, dir)) return dir;
        using var s = open();
        // made by the same build, always; with another list the folder would never count as whole
        if (!Convert.ToHexString(SHA256.HashData(s)).Equals(info.Hash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The engine inside Ellis.exe does not match its list of files.");
        s.Position = 0;
        using var zip = new ZipArchive(s, ZipArchiveMode.Read);
        Directory.CreateDirectory(root);
        // Half-made folders of a start that ended early: on a full disk each further try left another one. Nobody is making one now (UnpackTo).
        foreach (var part in Directory.GetDirectories(root, "engine-*.part-*"))
            try { Directory.Delete(part, true); } catch { }
        var tmp = dir + ".part-" + Environment.ProcessId;
        try { zip.ExtractToDirectory(tmp); }
        catch
        {
            try { Directory.Delete(tmp, true); } catch { }
            throw;
        }
        // Really on the disk before the folder counts as complete: a PC that crashes right after an update could be left with
        // files of the right size and nothing in them, and the next start would fail.
        Parallel.ForEach(Directory.GetFiles(tmp, "*", SearchOption.AllDirectories), new ParallelOptions { MaxDegreeOfParallelism = 4 }, f =>
            Again(() => { using var h = new FileStream(f, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete); h.Flush(true); }));
        File.WriteAllText(System.IO.Path.Combine(tmp, ".complete"), hash);
        Again(() => { if (Directory.Exists(dir)) Directory.Delete(dir, true); });
        Again(() => Directory.Move(tmp, dir));
        // Older unpacked engines (from earlier builds) are removed: they are only ever this program's own copies.
        foreach (var old in Directory.GetDirectories(root, "engine-*"))
            if (!string.Equals(old, dir, StringComparison.OrdinalIgnoreCase))
                try { Directory.Delete(old, true); } catch { /* in use by another copy: left for next time */ }
        return dir;
    }

    /// <summary>Every file of the engine is in the folder with its full size.</summary>
    static bool Whole(EngineInfo info, string dir)
    {
        foreach (var (name, size) in info.Files)
        {
            var f = new FileInfo(System.IO.Path.Combine(dir, name));
            if (!f.Exists || f.Length != size) return false;
        }
        return true;
    }

    /// <summary>Tries again for a few seconds: an antivirus often holds files that were only just written.</summary>
    static void Again(Action a)
    {
        for (int i = 0; ; i++)
        {
            try { a(); return; }
            catch (Exception e) when ((e is IOException || e is UnauthorizedAccessException) && i < 20) { Thread.Sleep(250); }
        }
    }

    void ReadLoop(Process p)
    {
        try
        {
            string? line;
            while ((line = p.StandardOutput.ReadLine()) != null)
            {
                JsonObject? msg;
                try { msg = JsonNode.Parse(line) as JsonObject; } catch { continue; }
                if (msg == null) continue;
                _heard = true;
                Marks.Out(msg, line);
                if (msg.TryGetPropertyValue("id", out var idn) && idn != null && msg.ContainsKey("r"))
                {
                    long id = idn.GetValue<long>();
                    TaskCompletionSource<JsonNode?>? tcs;
                    lock (_lock) { _pending.Remove(id, out tcs); }
                    tcs?.TrySetResult(msg["r"]?.DeepClone());
                }
                else if (msg.TryGetPropertyValue("ask", out var ask) && ask != null)
                {
                    long n = ask.GetValue<long>();
                    var dlg = msg["dialog"] as JsonObject ?? new JsonObject();
                    var app = System.Windows.Application.Current;
                    // Not on this thread: while a file dialog is open the engine's other answers (live alerts) must
                    // still be read.
                    _ = Task.Run(() =>
                    {
                        string[]? res = null;
                        try { res = app?.Dispatcher.Invoke(() => DialogHandler?.Invoke(dlg)); } catch { res = null; }
                        var arr = res == null ? null : new JsonArray(res.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
                        Send(new JsonObject { ["answer"] = n, ["r"] = arr });
                    });
                }
                else if (msg.ContainsKey("ui"))
                {
                    var app = System.Windows.Application.Current;
                    app?.Dispatcher.BeginInvoke(() => UiMessage?.Invoke(msg));
                }
            }
        }
        catch { /* pipe closed */ }
        int code = -1;
        try { p.WaitForExit(2000); code = p.HasExited ? p.ExitCode : -1; } catch { }
        if (!_heard && !_quit) Distrust(_dir);
        lock (_lock)
        {
            foreach (var t in _pending.Values) t.TrySetResult(new JsonObject { ["ok"] = false, ["error"] = "The Ellis engine stopped." });
            _pending.Clear();
        }
        System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => Exited?.Invoke(code));
    }

    /// <summary>The engine ended without a word. One of its files may be damaged in a way its size does not show (a power
    /// cut can leave zeros), so the next start unpacks them all again instead of failing the same way every time.</summary>
    public static void Distrust(string dir)
    {
        if (dir.Length == 0) return;
        try { File.Delete(System.IO.Path.Combine(dir, ".complete")); } catch { }
    }

    static void DrainErr(Process p)
    {
        try
        {
            var log = System.IO.Path.Combine(DataDir.Path, "native", "engine-stderr.log");
            string? line;
            var buf = new List<string>();
            while ((line = p.StandardError.ReadLine()) != null)
            {
                buf.Add(line);
                if (buf.Count > 400) buf.RemoveRange(0, 200);
                try { File.WriteAllLines(log, buf); } catch { }
            }
        }
        catch { }
    }

    void Send(JsonObject msg)
    {
        var w = _in;
        if (w == null) return;
        var line = msg.ToJsonString();
        lock (_lock)
        {
            try { w.WriteLine(line); } catch { }
        }
    }

    /// <summary>Calls one engine method. Never throws. Null replies become {"ok": true}, as in the web page.</summary>
    public async Task<JsonNode> Call(string name, params object?[] args)
    {
        if (!Running) return Err("The Ellis engine is not running.");
        var tcs = new TaskCompletionSource<JsonNode?>(TaskCreationOptions.RunContinuationsAsynchronously);
        long id;
        lock (_lock) { id = ++_next; _pending[id] = tcs; }
        var a = new JsonArray();
        foreach (var x in args) a.Add(ToNode(x));
        Marks.Back(a);
        Send(new JsonObject { ["id"] = id, ["m"] = name, ["a"] = a });
        JsonNode? r;
        bool work = name != "poll";
        if (work) Interlocked.Increment(ref _working);
        try { r = await tcs.Task.ConfigureAwait(true); }
        catch (Exception e) { return Err(e.Message); }
        finally { if (work) Interlocked.Decrement(ref _working); }
        return r ?? new JsonObject { ["ok"] = true };
    }

    public static JsonNode? ToNode(object? x) => x switch
    {
        null => null,
        JsonNode n => n.DeepClone(),
        string s => JsonValue.Create(s),
        bool b => JsonValue.Create(b),
        int i => JsonValue.Create(i),
        long l => JsonValue.Create(l),
        double d => JsonValue.Create(d),
        IEnumerable<string> ss => new JsonArray(ss.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray()),
        IEnumerable<long> ls => new JsonArray(ls.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray()),
        IEnumerable<int> iis => new JsonArray(iis.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray()),
        IEnumerable<object?> os => new JsonArray(os.Select(ToNode).ToArray()),
        _ => JsonSerializer.SerializeToNode(x),
    };

    static JsonObject Err(string text) => new() { ["ok"] = false, ["error"] = text };

    /// <summary>Asks the engine to stop (monitor, scans) and exit, then waits briefly.</summary>
    public void Quit()
    {
        _quit = true;
        try
        {
            if (Running)
            {
                Send(new JsonObject { ["id"] = 0, ["m"] = "host_quit", ["a"] = new JsonArray() });
                _proc!.WaitForExit(4000);
                if (!_proc.HasExited) _proc.Kill(true);
            }
        }
        catch { }
    }

    public void Dispose() => Quit();
}

/// <summary>An engine that ended by itself is started again three times in ten minutes, each time a little later. One that
/// still does not stay has a fault that starting cannot repair: then the user has to know.</summary>
public static class Comeback
{
    public static TimeSpan[] Waits = { TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(20) };
    public static readonly TimeSpan Within = TimeSpan.FromMinutes(10);
    public const int OtherEllis = 3;                    // the engine's exit code when another Ellis already runs
    static readonly List<DateTime> _tries = new();

    /// <summary>How long to wait before starting it again; null: leave it.</summary>
    public static TimeSpan? Next(int code, DateTime now)
    {
        _tries.RemoveAll(t => now - t > Within || t > now);
        if (code == OtherEllis || _tries.Count >= Waits.Length) return null;
        _tries.Add(now);
        return Waits[_tries.Count - 1];
    }
}

/// <summary>Where Ellis keeps its data: %LOCALAPPDATA%\Ellis, the same folder as the web version, so settings,
/// quarantine and history carry over. ELLIS_DATA_DIR overrides it (tests, and trying a build side by side).</summary>
public static class DataDir
{
    public static string Path
    {
        get
        {
            var o = Environment.GetEnvironmentVariable("ELLIS_DATA_DIR");
            if (!string.IsNullOrEmpty(o)) return o;
            return System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Ellis");
        }
    }

    /// <summary>Same suffix rule as engine_host.py, so a separate data folder is a separate single instance.</summary>
    public static string InstanceSuffix
    {
        get
        {
            var o = Environment.GetEnvironmentVariable("ELLIS_DATA_DIR");
            if (string.IsNullOrEmpty(o)) return "";
            var norm = System.IO.Path.GetFullPath(o).Replace('/', '\\').ToLowerInvariant();
            var h = SHA1.HashData(Encoding.UTF8.GetBytes(norm));
            return "." + Convert.ToHexString(h)[..8].ToLowerInvariant();
        }
    }
}
