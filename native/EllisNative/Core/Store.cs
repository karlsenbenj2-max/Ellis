// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Threading;

namespace Ellis.Core;

/// <summary>
/// The window's shared state: the port of the web page's S object, its render scheduling (mark/flush) and the
/// shared half of handleEvent. Views keep their own view-only state and subscribe to <see cref="Flushed"/> (dirty
/// parts, as in mark()) and <see cref="EventArrived"/> (every engine event, after the shared handling below).
/// Everything here runs on the UI thread.
/// </summary>
public sealed class Store
{
    public static Store I { get; } = new();

    public EngineClient Api => EngineClient.Instance;

    // ---- the S object
    public JsonObject? State;                       // get_state()
    public string View = "overview";
    // scan
    // The engine's ids are text ("r12", "f3", "e5"), never numbers: read as numbers they all became 0, and every
    // result replaced the one before it.
    public readonly Dictionary<string, JsonObject> Results = new();   // id -> scan_result item
    public bool Scanning;
    public string ScanLabel = "";
    public JsonObject? ScanProg;                    // {done,total,path,scanned}
    public JsonObject? ScanDone;                    // the scan_done event
    public bool ShowClean;
    // check
    public readonly Dictionary<string, JsonObject> Findings = new();
    public bool Checking;
    public JsonObject? CheckProg;                   // {step,steps,name}
    public string CheckWhich = "all";
    public bool CheckStartedHere;
    // real-time
    public readonly List<JsonObject> Events = new();
    /// <summary>So many the event log holds (protect.py, HISTORY_SHOWN).</summary>
    public const int MostEvents = 20_000;
    /// <summary>... and so many are kept on the disk (HISTORY_MAX).</summary>
    public const int KeptEvents = 50_000;

    /// <summary>Too many events: the least important go first, the oldest of them before the newer. A flood of ordinary entries must
    /// not push out the one that says that malware was found. It waits until there are some more, so that not each new one costs this.</summary>
    public static void Thin(List<JsonObject> events, int most)
    {
        if (events.Count <= most + most / 40) return;
        static int Weight(JsonObject e) => J.Str(e, "level") is "warning" or "error" ? 4 : Fmt.Rank(J.Str(e, "level"));
        var go = Enumerable.Range(0, events.Count).OrderBy(i => Weight(events[i])).ThenBy(i => i).Take(events.Count - most).ToHashSet();
        int at = 0;
        events.RemoveAll(_ => go.Contains(at++));
    }
    /// <summary>An event as it is kept: only what it says. A plain copy keeps the text it was read from as well, and a copy of every
    /// name in it, and 20,000 such events are tens of megabytes. held: words that many events have in common are then held once.</summary>
    public static JsonObject Slim(JsonObject e, Dictionary<string, string>? held = null)
    {
        var all = new List<KeyValuePair<string, JsonNode?>>(e.Count + 1);
        foreach (var (name, v) in e)
        {
            JsonNode? kept = null;
            if (v is JsonValue x)
                switch (x.GetValueKind())
                {
                    case JsonValueKind.True: kept = JsonValue.Create(true); break;
                    case JsonValueKind.False: kept = JsonValue.Create(false); break;
                    case JsonValueKind.String:
                        string? s;
                        // (half of a surrogate pair, which a file name can hold: it can't be read as text, and is kept as it came)
                        try { s = x.GetValue<string>(); }
                        catch (InvalidOperationException) { break; }
                        if (held != null && !held.TryAdd(s, s)) s = held[s];
                        kept = JsonValue.Create(s);
                        break;
                }
            all.Add(new(string.Intern(name), kept ?? v?.DeepClone()));
        }
        // with its number's place already there: made one by one, the names would get room for twice as many
        if (!e.ContainsKey("_seq")) all.Add(new("_seq", null));
        return new JsonObject(all);
    }
    public long Seq;
    public int UnseenAlerts;
    /// <summary>The window is on the screen (not in the tray, not minimised), and the Event log is the tab that is open
    /// on the Real-time page. Only with both, and that page open, does a new alert appear in front of the user.</summary>
    public bool OnScreen, LogOpen;
    public bool LogShown => OnScreen && Motion.Seen && LogOpen && View == "realtime";
    public void AlertsSeen()
    {
        if (UnseenAlerts == 0) return;
        UnseenAlerts = 0;
        Mark("navn", "overview");
    }
    /// <summary>The last things that were checked, the newest at the end (never more than MostChecks).</summary>
    public readonly List<Ellis.Controls.LogLine> Checks = new();
    public const int MostChecks = 60;

    /// <summary>What was checked today, and how much of it in each hour. known: the engine has said something about today.</summary>
    public (bool known, long total, long[] hours) Today()
    {
        var hours = new long[24];
        if (J.Obj(State, "today") is not { } t) return (false, 0, hours);
        // (the engine starts a new day by itself; this is for an engine that has gone quiet, and for a clock that was set)
        if (Fmt.ToDate(J.Str(t, "date")) is { } day && Math.Abs((DateTime.Today - day.Date).TotalDays) > 1) return (false, 0, hours);
        int i = 0;
        foreach (var n in J.Arr(t, "hours").Take(24)) hours[i++] = n is JsonValue v && (v.TryGetValue(out long l) || v.TryGetValue(out int k) && (l = k) == k) ? Math.Max(0, l) : 0;
        return (true, Math.Max(0, J.Long(t, "total", hours.Sum())), hours);
    }

    // quarantine
    public List<JsonObject> QItems = new();
    public string QError = "";                      // why the list could not be read, "" when it could
    // Gatekeeper (gate_status): paused programs waiting for an answer, blocked files, allowed programs
    public JsonObject? Gate;
    public int GateHeld, GateLocked;
    // Check my PC and the weekly check (from get_state, kept while a run is going)
    public JsonObject? Pc, Weekly;
    // tools page (updates) – the count of pending app updates shows in the sidebar
    public int UpdatesPending;
    public bool UpdInstalling;
    // misc
    public readonly Dictionary<string, JsonNode> ReportCache = new();
    public DateTime LastStateAt = DateTime.MinValue;
    public DateTime LastOkAt = DateTime.MinValue;
    public bool Lost;
    /// <summary>The engine process has ended: nothing is being watched, whatever the last state said.</summary>
    public bool EngineGone;
    /// <summary>... and a new one is being started.</summary>
    public static bool ComingBack;
    public const int LostAfterMs = 45000;

    /// <summary>Parts that need drawing again: side, navn, overview, scan, scanprog, check, checkprog, realtime,
    /// rtlog, quarantine, harden, settings, other, live (what was checked just now).</summary>
    public event Action<HashSet<string>>? Flushed;
    /// <summary>Every engine event (from poll), after the shared handling.</summary>
    public event Action<JsonObject>? EventArrived;
    /// <summary>A notice for the notice area: (level, text, sticky).</summary>
    public event Action<string, string, bool>? NoticeRaised;
    /// <summary>Asks the main window to show a view.</summary>
    public event Action<string>? GoRequested;

    HashSet<string> _dirty = new();
    bool _flushQueued;

    public void Mark(params string[] parts)
    {
        foreach (var p in parts) _dirty.Add(p);
        if (_flushQueued) return;
        _flushQueued = true;
        Application.Current.Dispatcher.BeginInvoke(DispatcherPriority.Render, new Action(Flush));
    }

    void Flush()
    {
        _flushQueued = false;
        var d = _dirty;
        _dirty = new HashSet<string>();
        if (State == null) return;
        Flushed?.Invoke(d);
    }

    public void Notice(string level, string text, bool sticky = false) => NoticeRaised?.Invoke(level ?? "info", text ?? "", sticky);
    public void Go(string view) => GoRequested?.Invoke(view);

    public Task<JsonNode> Call(string name, params object?[] args) => Api.Call(name, args);

    // ---- state
    public void Heard()
    {
        LastOkAt = DateTime.UtcNow;
        if (Lost) { Lost = false; Mark("side", "overview", "realtime"); }
    }

    /// <summary>The engine runs but does not answer: from here on nothing shows the last status as if it were current.</summary>
    public void ContactLost()
    {
        if (Lost || EngineGone) return;
        Lost = true;
        Mark("side", "overview", "realtime");
    }

    public event Action? StateRefreshed;

    public async Task<JsonObject?> RefreshState()
    {
        var r = await Call("get_state");
        if (r is not JsonObject st || J.IsErr(st)) return State;
        State = st;
        Heard();
        if (st["pc"] is JsonObject pp)
            Pc = Pc != null && J.Bool(Pc, "running") && J.Bool(pp, "running") ? Merge(pp, Pc, "step", "steps", "name") : pp;
        if (st["weekly"] is JsonObject ww)
            Weekly = Weekly != null && J.Bool(Weekly, "running") && J.Bool(ww, "running") ? Merge(ww, Weekly, "step", "steps", "name") : ww;
        LastStateAt = DateTime.UtcNow;
        if (st["settings"] is JsonObject s && s["show_clean"] is JsonValue sc && sc.TryGetValue(out bool b)) ShowClean = b;
        Ease.Look();
        Pending.ShowLook();                                 // a look that waits for Apply stays on show
        Mark("overview", "side", "realtime", "settings", "harden", "navn");
        // Ellis can quarantine by itself while the list is open. Compared with the last count from the engine, not with
        // the list: that one can stay different (a list that cannot be read), and would then be asked for every time.
        long held = J.Long(st, "quarantine_count");
        if (_held >= 0 && held != _held) QuarantineMoved();
        _held = held;
        StateRefreshed?.Invoke();
        return st;
    }

    /// <summary>The engine stopped by itself. From here on every place that shows protection says it is off, and
    /// closing the window closes Ellis (it only stays in the tray while it is protecting).</summary>
    public void EngineStopped()
    {
        EngineGone = true;
        if (State != null)
        {
            State["realtime_on"] = false;
            State["protection"] = new JsonObject { ["state"] = "off", ["problems"] = new JsonArray(GoneText) };
            foreach (var l in J.Arr(State, "layers").OfType<JsonObject>()) if (J.Str(l, "state") != "planned") l["state"] = "off";
        }
        if (Gate != null) Gate["realtime_on"] = false;
        foreach (var run in new[] { Pc, Weekly }) if (run != null) run["running"] = false;
        if (Scanning)
        {
            // the scan ended with the engine: every page hears that it did not finish, and what it had found by then
            var counts = new JsonObject();
            foreach (var g in Results.Values.GroupBy(r => J.Str(r, "level"))) counts[g.Key] = g.Count();
            HandleEvent(new JsonObject { ["type"] = "scan_done", ["failed"] = true, ["files"] = J.Long(ScanProg, "done"), ["scanned"] = J.Long(ScanProg, "scanned"), ["counts"] = counts });
        }
        if (Checking) EndCheck(false);
        Buddy.ResetSay();
        Mark("side", "navn", "overview", "realtime", "scan", "scanprog", "check", "checkprog", "blocked", "settings");
    }
    public static string GoneText => ComingBack ? "The Ellis engine has stopped. Ellis is starting it again. Until then nothing is being watched."
        : "The Ellis engine has stopped, so nothing is being watched. Close Ellis and open it again.";

    /// <summary>Asks a newly started engine for its state. True once it has answered: then everything shows that state again.</summary>
    public async Task<bool> EngineBack()
    {
        if (await Call("get_state") is not JsonObject st || J.IsErr(st)) return false;
        EngineGone = ComingBack = false;
        Heard();
        _ = Call("host_ready");
        _ = Call("host_visible", OnScreen);
        await RefreshState();
        _ = RefreshQuarantine();
        _ = RefreshGate();
        Mark("side", "navn", "overview", "realtime", "scan", "scanprog", "check", "checkprog", "blocked", "settings");
        PollLoop();
        return true;
    }

    static JsonObject Merge(JsonObject fresh, JsonObject old, params string[] keep)
    {
        var o = (JsonObject)fresh.DeepClone();
        foreach (var k in keep) o[k] = old[k]?.DeepClone();
        return o;
    }

    public async Task RefreshQuarantine()
    {
        var r = await Call("quarantine_list");
        if (r is JsonArray a)
        {
            QItems = a.OfType<JsonObject>().ToList();
            QError = "";
            if (State != null) State["quarantine_count"] = QItems.Count;
            Mark("quarantine", "navn", "overview");
        }
        else { QError = J.ErrText(r); Mark("quarantine"); }
    }

    long _held = -1;                                // items in quarantine, as the engine last said; -1: not asked yet
    bool _qBusy, _qAgain;
    /// <summary>Something went into or out of quarantine by itself. Many at once ask for the list only a few times.</summary>
    async void QuarantineMoved()
    {
        if (_qBusy) { _qAgain = true; return; }
        _qBusy = true;
        try
        {
            do
            {
                await Task.Delay(200);
                _qAgain = false;
                await RefreshQuarantine();
            } while (_qAgain);
        }
        finally { _qBusy = false; }
    }

    bool _gateBusy;
    public async Task RefreshGate()
    {
        if (_gateBusy) return;
        _gateBusy = true;
        try
        {
            if (await Call("gate_status") is JsonObject o && !J.IsErr(o))
            {
                Gate = o;
                GateHeld = J.Arr(o, "held").Count;
                GateLocked = J.Arr(o, "locked").Count;
                Mark("blocked", "navn");        // not "settings": that page asks for this while it is drawn, and would never stop
            }
        }
        finally { _gateBusy = false; }
    }

    // ---- protection (shared by the sidebar, Home and the tray)
    public (string state, List<string> problems) Protection()
    {
        var st = State;
        if (EngineGone) return ("off", new() { GoneText });
        if (Lost) return ("partial", new() { "This window has stopped getting answers from Ellis, so the status may be out of date. Close Ellis from the tray icon and open it again." });
        if (st == null) return ("checking", new());
        bool rt = J.Bool(st, "realtime_on");
        if (st["protection"] is JsonObject p && p["state"] is JsonValue && p["problems"] is JsonArray pa && (J.Str(p, "state") == "off") == !rt)
            return (J.Str(p, "state"), pa.Select(x => x?.ToString() ?? "").ToList());
        if (!rt) return ("off", new() { "Real-time protection is off." });
        var dm = J.Str(st, "defender_mode");
        if (dm == "off") return ("partial", new() { "No antivirus is active: Microsoft Defender is off and Windows names no other antivirus that is on." });
        if (dm != "active" && dm != "passive") return ("partial", new() { "Ellis could not confirm that an antivirus is active." });
        return ("protected", new());
    }

    /// <summary>armed | partial | checking | off</summary>
    public string ShieldMode()
    {
        var s = Protection().state;
        return s == "protected" ? "armed" : s == "off" ? "off" : s == "checking" ? "checking" : "partial";
    }

    public static readonly Dictionary<string, string> ShieldWords = new()
    { ["armed"] = "Protection on", ["partial"] = "Partly protected", ["checking"] = "Checking…", ["off"] = "Protection off" };

    public int OpenThreats() => Results.Values.Count(r => !J.Bool(r, "quarantined") && Fmt.Rank(J.Str(r, "level")) >= 4);
    public int SeriousFindings() => Findings.Values.Count(f => !J.Bool(f, "quarantined") && Fmt.Rank(J.Str(f, "level")) >= 4);

    // ---- checks (shared because events start and end them)
    public event Action<bool>? CheckBegan;          // here?
    public event Action<bool>? CheckEnded;          // finished? (false: it stopped without a result)

    public void BeginCheck(bool here)
    {
        Checking = true;
        CheckStartedHere = here;
        CheckProg = null;
        Findings.Clear();
        Buddy.Tick();
        CheckBegan?.Invoke(here);
        Mark("check", "checkprog", "overview", "navn");
    }

    public void EndCheck(bool finished = true)
    {
        Checking = false;
        CheckProg = null;
        Buddy.Tick();
        CheckEnded?.Invoke(finished);
        Mark("check", "checkprog", "overview", "navn");
    }

    // ---- poll loop (port of pollLoop)
    bool _polling;
    public async void PollLoop()
    {
        if (_polling) return;
        _polling = true;
        try
        {
            while (Api.Running)
            {
                var evs = await Call("poll");
                if (evs is JsonArray arr)
                {
                    Heard();
                    foreach (var e in arr.OfType<JsonObject>())
                    {
                        try { HandleEvent(e); } catch (Exception ex) { App.LogUi("event " + J.Str(e, "type"), ex); }
                    }
                }
                if ((DateTime.UtcNow - LastStateAt).TotalMilliseconds > (Checking ? 20000 : 30000))
                {
                    var st = await RefreshState();
                    if (st != null && st["checking"] is JsonValue cv && cv.TryGetValue(out bool c) && !c && Checking) EndCheck(false);   // its result has not arrived
                }
                await Task.Delay(Scanning || Checking ? 300 : 1000);
            }
        }
        finally { _polling = false; }
    }

    /// <summary>The shared part of handleEvent: state that more than one view (or the sidebar) reads.</summary>
    public void HandleEvent(JsonObject ev)
    {
        var type = J.Str(ev, "type");
        switch (type)
        {
            case "scan_start":
                Scanning = true;
                ScanLabel = J.Str(ev, "label", "Scan");
                ScanProg = new JsonObject { ["done"] = 0, ["total"] = J.Long(ev, "total"), ["path"] = "" };
                ScanDone = null;
                Results.Clear();
                ReportCache.Clear();
                Buddy.Say("scanstart", ScanLabel + " started");
                Buddy.Tick();
                Mark("scan", "scanprog", "overview");
                break;
            case "scan_progress":
                if (!Scanning) { Scanning = true; Mark("overview"); Buddy.Tick(); }
                ScanProg = new JsonObject { ["done"] = J.Long(ev, "done"), ["total"] = J.Long(ev, "total"), ["path"] = J.Str(ev, "path"), ["scanned"] = J.Long(ev, "scanned") };
                if (J.Long(ev, "total") > 0) Buddy.Say("scan", "Scanning " + Fmt.Num(J.Long(ev, "done")) + " of " + Fmt.Num(J.Long(ev, "total")));
                else Buddy.Say("listing", "Listing files");
                Mark("scanprog");
                break;
            case "scan_result":
                if (ev["item"] is JsonObject r && r["id"] != null)
                {
                    r = (JsonObject)r.DeepClone();
                    var id = J.Str(r, "id");
                    if (string.IsNullOrEmpty(J.Str(r, "name"))) r["name"] = Fmt.BaseOf(J.Str(r, "path"));
                    if (r["folder"] == null) r["folder"] = Fmt.ParentOf(J.Str(r, "path"));
                    r["level"] = J.Str(r, "level", "low").ToLowerInvariant();
                    bool fresh = !Results.ContainsKey(id);
                    Results[id] = r;
                    if (fresh && Fmt.Rank(J.Str(r, "level")) >= 4 && !J.Bool(r, "quarantined")) Buddy.Alarm();
                    if (J.Bool(r, "quarantined")) QuarantineMoved();
                    Mark("scan", "navn");
                }
                break;
            case "scan_done":
            {
                Scanning = false;
                ScanDone = (JsonObject)ev.DeepClone();
                ScanLabel = J.Str(ev, "label", ScanLabel);          // more items from File Explorer may have joined it
                var counts = ev["counts"] as JsonObject;
                long risky = J.Long(counts, "critical") + J.Long(counts, "high") + J.Long(counts, "medium");
                long unread = J.Long(ev, "errors"), closed = J.Long(ev, "folders_unread");
                if (J.Bool(ev, "stopped")) Buddy.Say("result", "Scan stopped");
                else if (J.Bool(ev, "failed")) Buddy.Say("result", "Scan did not finish");
                else if (risky > 0) { Buddy.Say("result", "Found " + Fmt.Plural(risky, "risky file")); Buddy.Review(2 * Buddy.ReviewMs); }
                else if (unread > 0) { Buddy.Say("result", Fmt.Plural(unread, "file") + " not scanned"); Buddy.Review(Buddy.ReviewMs); }
                else if (closed > 0) { Buddy.Say("result", Fmt.Plural(closed, "folder") + " not opened"); Buddy.Review(Buddy.ReviewMs); }
                else { Buddy.Say("result", "No problems found"); Buddy.Hop(); }
                Buddy.Tick();
                Mark("scan", "scanprog", "overview", "navn");
                _ = RefreshState();
                break;
            }
            case "check_progress":
                if (!Checking) BeginCheck(false);
                CheckProg = new JsonObject { ["step"] = J.Long(ev, "step"), ["steps"] = J.Long(ev, "steps"), ["name"] = J.Str(ev, "name") };
                Buddy.Say("check:" + J.Str(ev, "name"), "Checking " + (J.Str(ev, "name") is { Length: > 0 } n ? n.ToLowerInvariant() : "this PC"));
                Mark("checkprog");
                break;
            case "score":
                if (State != null)
                {
                    State["score"] = ev["score"]?.DeepClone();
                    State["last_check"] = new JsonObject { ["when"] = DateTime.Now.ToString("s"), ["score"] = ev["score"]?.DeepClone(), ["lowers"] = ev["lowers"]?.DeepClone() };
                }
                Mark("overview");
                break;
            case "findings":
            {
                if (!Checking) BeginCheck(false);
                Findings.Clear();
                foreach (var f0 in (ev["items"] as JsonArray ?? new JsonArray()).OfType<JsonObject>())
                {
                    if (f0["id"] == null) continue;
                    var f = (JsonObject)f0.DeepClone();
                    f["level"] = J.Str(f, "level", "info").ToLowerInvariant();
                    f["kindOf"] = "finding";
                    f["_seq"] = ++Seq;
                    if (string.IsNullOrEmpty(J.Str(f, "area"))) f["area"] = J.Str(ev, "label");
                    f["name"] = !string.IsNullOrEmpty(J.Str(f, "path")) ? Fmt.BaseOf(J.Str(f, "path")) : J.Str(f, "title");
                    Findings[J.Str(f, "id")] = f;
                }
                EndCheck();
                int serious = Findings.Values.Count(x => Fmt.Rank(J.Str(x, "level")) >= 3);
                if (Findings.Values.Any(x => Fmt.Rank(J.Str(x, "level")) >= 4)) Buddy.Alarm();
                Buddy.Say("result", serious > 0 ? Fmt.Plural(serious, "thing") + " to look at" : "No problems found");
                if (serious > 0) Buddy.Review(2 * Buddy.ReviewMs);
                Buddy.Tick();
                break;
            }
            case "rt_event":
                if (ev["item"] is JsonObject e0)
                {
                    var e = Slim(e0);
                    e["level"] = J.Str(e, "level", "info").ToLowerInvariant();
                    e["_seq"] = ++Seq;
                    Events.Add(e);
                    Thin(Events, MostEvents);
                    int rk = Fmt.Rank(J.Str(e, "level"));
                    if (rk >= 4 && !LogShown) UnseenAlerts++;
                    if (rk >= 4)
                    {
                        Buddy.Alarm();
                        Buddy.Review(Buddy.BurstMs + Buddy.ReviewMs);
                        Buddy.Say("rt:" + J.Long(e, "_seq"), J.Bool(e, "quarantined") ? "Quarantined something" : "Spotted something");
                    }
                    Mark("rtlog", "overview", "navn");
                    if (J.Bool(e, "quarantined")) QuarantineMoved();
                    if (J.Str(e, "title").Contains("Gatekeeper")) _ = RefreshGate();
                }
                break;
            case "checked":
                foreach (var c in J.Arr(ev, "items").OfType<JsonObject>().TakeLast(MostChecks))
                {
                    var level = J.Str(c, "level").ToLowerInvariant();
                    Checks.Add(new(J.Str(c, "at"), J.Str(c, "what"), Ellis.Controls.LogLine.Plain(J.Str(c, "name")), Ellis.Controls.LogLine.Word(level), Ellis.Controls.LogLine.Colour(level)));
                }
                if (Checks.Count > MostChecks) Checks.RemoveRange(0, Checks.Count - MostChecks);
                if (State != null && ev["today"] is JsonObject day) State["today"] = day.DeepClone();
                Mark("live");
                break;
            case "gate":
                _ = RefreshGate();
                break;
            case "protection":
                if (State != null && ev["protection"] is JsonObject pr)
                {
                    State["protection"] = pr.DeepClone();
                    if (ev["realtime_on"] is JsonValue rv && rv.TryGetValue(out bool ron)) State["realtime_on"] = ron;
                    if (!string.IsNullOrEmpty(J.Str(ev, "defender_mode"))) { State["defender_mode"] = J.Str(ev, "defender_mode"); State["av_name"] = J.Str(ev, "av_name"); }
                    Mark("realtime", "side", "overview");
                }
                break;
            case "rt_state":
                if (State != null) State["realtime_on"] = J.Bool(ev, "on");
                _ = RefreshGate();
                Buddy.ResetSay();
                Mark("realtime", "side", "overview");
                break;
            case "notice":
                Notice(J.Str(ev, "level", "info"), J.Str(ev, "text"));
                break;
            case "update_state":
                if (State != null && ev["update"] is JsonObject up) { State["update"] = up.DeepClone(); Mark("settings"); }
                break;
            case "intel_state":
                if (State != null && ev["intel"] is JsonObject it) { State["intel"] = it.DeepClone(); Mark("settings"); }
                break;
            case "goto":
                var v = J.Str(ev, "view");
                if (ViewKeys.All.Contains(v)) Go(v);
                break;
        }
        EventArrived?.Invoke(ev);
    }
}

public static class ViewKeys
{
    public static readonly string[] All = { "overview", "scan", "check", "realtime", "quarantine", "blocked", "harden", "settings", "other" };
}
