// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace Ellis.Core;

/// <summary>
/// Things more than one page does: start a scan or a check, switch real-time protection, quarantine or allow a file,
/// report a wrong rating, and the staged settings ("Apply changes"). Ports of askScan, startScan, runCheck,
/// setRealtime, quarantineFlow, allowFlow, reportWrong, lookupHash, copyBtn, reasonList, reportBlock and the
/// pend/stage/applyPending helpers in app.js.
/// </summary>
public static class Actions
{
    static Store S => Store.I;

    // ================================================================= scans

    static readonly Dictionary<string, (string title, string body)> ScanAsk = new()
    {
        ["threat"] = ("Start a threat scan?", "Ellis checks running programs and start-up items first, then Downloads, Desktop and start-up folders, and looks for risky file types in Documents, Temp, AppData and other places where programs put files. In Downloads and Desktop it looks for the file types malware uses up to eight folders deep; a full scan goes all the way. It usually takes a few minutes."),
        ["quick"] = ("Start a quick scan?", "Ellis checks Downloads, Desktop and start-up folders, and looks for risky file types in Documents, Temp, AppData and other places where programs put files. In Downloads and Desktop it looks for the file types malware uses up to eight folders deep; a full scan goes all the way. It usually takes a minute or two."),
        ["full"] = ("Start a full scan?", "Ellis checks every internal and USB drive of this PC, looking at the file types malware uses. Discs, mounted ISO images and network drives are left out: pick those under \"Choose what to scan\". This can take a long time. It runs at low priority and slows down while you type, so the PC stays usable."),
    };

    /// <summary>Raised when a scan of this kind starts from here (the Scan page uses it to show its animation).</summary>
    public static event Action<string>? ScanStarting;

    public static void AskScan(string kind) => _ = OneClick.Alone("scan", () => AskScanNow(kind));

    static async Task AskScanNow(string kind)
    {
        if (S.Scanning) { S.Go("scan"); return; }
        if (ScanAsk.TryGetValue(kind, out var a))
        {
            var ok = await Ui.Confirm(a.title, new object[] { a.body, Ui.P("You can stop it at any time.", "Ink3") }, "Start scan", focusCancel: true);
            if (!ok) return;
        }
        await StartScan(kind);
    }

    public static async Task StartScan(string kind)
    {
        if (S.Scanning) { S.Go("scan"); return; }
        ScanStarting?.Invoke(kind);
        var r = await S.Call("start_scan", kind, S.ShowClean);
        if (J.IsErr(r))
        {
            if (J.Str(r, "error") == "cancelled") return;
            S.Notice("high", "Could not start the scan: " + J.ErrText(r));
            return;
        }
        S.Go("scan");
        if (!S.Scanning)
        {
            S.Scanning = true;
            S.ScanProg = new JsonObject { ["done"] = 0, ["total"] = 0, ["path"] = "" };
            Buddy.Say("scanstart", "Starting the scan");
            Buddy.Tick();
            S.Mark("scanprog", "overview");
        }
    }

    /// <summary>Scans files or folders the window picked (or that were dropped on the tray-less Explorer verb).</summary>
    public static async Task ScanPaths(IEnumerable<string> paths)
    {
        var list = paths.ToList();
        if (list.Count == 0) return;
        if (S.Scanning) { S.Go("scan"); return; }
        ScanStarting?.Invoke("pick");
        var r = await S.Call("host_scan_paths", new JsonArray(list.Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()));
        if (J.IsErr(r)) { S.Notice("high", "Could not start the scan: " + J.ErrText(r)); return; }
        S.Go("scan");
    }

    // ================================================================= system check

    public static void RunCheck(string which) => _ = OneClick.Alone("check", () => RunCheckNow(which));

    static async Task RunCheckNow(string which)
    {
        if (S.Checking) { S.Go("check"); return; }
        S.CheckWhich = string.IsNullOrEmpty(which) ? "all" : which;
        CheckWhichChanged?.Invoke();
        var r = await S.Call("run_check", S.CheckWhich);
        if (J.IsErr(r)) { S.Notice("high", "Could not start the check: " + J.ErrText(r)); return; }
        S.BeginCheck(true);
    }
    public static event Action? CheckWhichChanged;

    /// <summary>The button to the page where a finding is put right ("page" from the engine), or null when it has none.</summary>
    public static Button? PageButton(JsonObject finding, string style = "Btn")
    {
        var page = J.Str(finding, "page");
        if (page == "") return null;
        if (page == "harden") return Ui.Btn("Open Harden Windows", () => S.Go("harden"), style);
        var text = page == "uac" ? "Open the UAC settings" : page is "windowsupdate" or "remotedesktop" or "proxy" ? "Open Windows Settings" : "Open Windows Security";
        return Ui.Btn(text, async () =>
        {
            var r = await S.Call("open_settings", page);
            if (J.IsErr(r)) S.Notice("medium", "Could not open the page: " + J.ErrText(r));
        }, style);
    }

    /// <summary>Home's main button: the threat scan and the system check, one after the other. Nothing is asked first: it changes
    /// nothing, except that what the quarantine rules cover goes to quarantine, as in every scan. While something runs, it shows that.</summary>
    public static async Task CheckMyPc()
    {
        if (S.Scanning) { S.Go("scan"); return; }
        if (S.Checking) { S.Go("check"); return; }
        var r = await S.Call("check_pc");
        if (J.IsErr(r)) { S.Notice("medium", "Could not start checking this PC: " + J.ErrText(r)); return; }
        var d = (JsonObject)(S.Daily ?? new JsonObject()).DeepClone();
        d["running"] = true;
        d["step"] = 0;
        S.Daily = d;
        S.Mark("overview", "settings");
    }

    // ================================================================= real-time protection

    public static event Action<bool>? RealtimeBusy;

    public static async Task SetRealtime(bool on)
    {
        var ok = on
            ? await Ui.Confirm("Turn on real-time protection?", new object[] { "Ellis will watch in the background with the options ticked on the Real-time protection page, and warn you when something new and risky shows up." }, "Yes, turn on", focusCancel: true)
            : await Ui.Confirm("Turn off real-time protection?", new object[] { "New downloads, start-up changes, USB drives and pasted commands will not be checked until you turn it back on." }, "Yes, turn off", danger: true, focusCancel: true);
        if (!ok) { S.Mark("realtime"); return; }
        RealtimeBusy?.Invoke(true);
        var r = await S.Call("set_realtime", on);
        RealtimeBusy?.Invoke(false);
        if (J.IsErr(r))
        {
            if (J.Str(r, "error") != "cancelled") S.Notice("high", "Could not switch real-time protection " + (on ? "on" : "off") + ": " + J.ErrText(r));
            S.Mark("realtime");
            return;
        }
        if (S.State != null) S.State["realtime_on"] = r is JsonObject o && o["on"] is JsonValue v && v.TryGetValue(out bool b) ? b : on;
        S.Mark("realtime", "side", "overview");
        _ = S.RefreshState();
    }

    // ================================================================= quarantine / allow

    /// <summary>Quarantine from any table. Items need id, name, path, level (and quarantined / kindOf).</summary>
    public static Task QuarantineFlow(IEnumerable<JsonObject> items) => OneClick.Alone("quarantine", () => QuarantineNow(items));

    static async Task QuarantineNow(IEnumerable<JsonObject> items)
    {
        var list = items.Where(r => r != null && !J.Bool(r, "quarantined") && (J.Str(r, "kindOf") != "finding" || Fmt.IsFilePath(J.Str(r, "path")))).ToList();
        if (list.Count == 0) return;
        bool one = list.Count == 1;
        var ok = await Ui.Confirm(
            one ? "Quarantine " + J.Str(list[0], "name") + "?" : "Quarantine " + Fmt.Plural(list.Count, "file") + "?",
            new object[]
            {
                (one ? "The file is" : "The files are") + " moved out of " + (one ? "its folder" : "their folders") + " and stored scrambled so " + (one ? "it" : "they") + " cannot run. You can restore from the Quarantine page.",
                Ui.NameList(list.Select(r => (J.Str(r, "name"), (string?)J.Str(r, "level"), (string?)J.Str(r, "path")))),
                Ui.P("If a program is using a file, close it first.", "Ink3"),
            },
            one ? "Quarantine" : "Quarantine " + Fmt.Num(list.Count));
        if (!ok) return;
        var res = await InParts("quarantine", list.Select(r => r["id"]).ToList(), 500);
        var running = await ApplyQuarantineResults(res, true);
        if (running.Count == 0) return;
        var names = new StackPanel();
        foreach (var b in running)
            names.Children.Add(Ui.T(J.Str(b, "name") + " (" + string.Join(", ", J.Arr(b, "running").Select(p => "PID " + J.Long(p, "pid"))) + ")", "Body"));
        var stop = await Ui.Confirm(
            running.Count == 1 ? J.Str(running[0], "name") + " is running" : Fmt.Plural(running.Count, "program") + " are running",
            new object[] { "Ellis can stop " + (running.Count == 1 ? "the program" : "them") + " and then quarantine the file. Anything unsaved in " + (running.Count == 1 ? "it" : "them") + " is lost.", names },
            "Stop and quarantine");
        if (stop) await ApplyQuarantineResults(await InParts("quarantine_stop", running.Select(b => b["id"]).ToList(), 50), false);
    }

    /// <summary>The engine takes a limited number of items in one go: a long list is sent in parts, so none is left out.</summary>
    static async Task<JsonNode> InParts(string call, List<JsonNode?> ids, int size)
    {
        var all = new JsonArray();
        for (int i = 0; i < ids.Count; i += size)
        {
            var part = ids.Skip(i).Take(size).ToList();
            var r = await S.Call(call, new JsonArray(part.Select(x => x?.DeepClone()).ToArray()));
            if (r is JsonArray a) foreach (var x in a) all.Add(x?.DeepClone());
            else if (ids.Count <= size) return r;
            else foreach (var id in part) all.Add(new JsonObject { ["id"] = id?.DeepClone(), ["ok"] = false, ["info"] = J.ErrText(r) });
        }
        return all;
    }

    /// <summary>Raised after quarantine results are applied, so grids can repaint rows.</summary>
    public static event Action? ItemsChanged;
    public static void RaiseItemsChanged() => ItemsChanged?.Invoke();

    /// <summary>Marks the one scan result, event or finding with this id as quarantined, and nothing else.</summary>
    public static void MarkQuarantined(string id)
    {
        if (id.Length == 0) return;
        if (S.Results.TryGetValue(id, out var r)) r["quarantined"] = true;
        if (S.Findings.TryGetValue(id, out var f)) f["quarantined"] = true;
        foreach (var e in S.Events) if (J.Str(e, "id") == id) e["quarantined"] = true;
    }

    /// <summary>A file came back from quarantine to `dest`: every row about that file is open again. A row whose file came
    /// back under another name or in another folder stays as it is, as there is nothing at the path it shows.</summary>
    public static void MarkRestored(string dest, string sha)
    {
        if (dest.Length == 0) return;
        const string suffix = " - QUARANTINED";
        var there = FullPath(dest);
        bool changed = false;
        foreach (var r in S.Results.Values.Concat(S.Events).Concat(S.Findings.Values))
        {
            if (!J.Bool(r, "quarantined") || !FullPath(J.Str(r, "path")).Equals(there, StringComparison.OrdinalIgnoreCase)) continue;
            var own = J.Str(r, "sha256");
            if (own != "" && sha != "" && !own.Equals(sha, StringComparison.OrdinalIgnoreCase)) continue;
            r["quarantined"] = false;
            var v = J.Str(r, "verdict");
            if (v.EndsWith(suffix, StringComparison.Ordinal)) r["verdict"] = v[..^suffix.Length];
            changed = true;
        }
        if (!changed) return;
        S.Mark("scan", "rtlog", "check", "navn", "overview");
        ItemsChanged?.Invoke();
    }

    /// <summary>One spelling per file: a start-up entry may say C:/x/y.exe or C:\x\bin\..\y.exe.</summary>
    static string FullPath(string p)
    {
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) return p[4..];
        try { return System.IO.Path.GetFullPath(p); } catch (Exception) { return p; }
    }

    static async Task<List<JsonObject>> ApplyQuarantineResults(JsonNode res, bool offerStop)
    {
        var running = new List<JsonObject>();
        if (res is not JsonArray arr) { S.Notice("high", "Quarantine failed: " + J.ErrText(res)); return running; }
        int good = 0;
        var bad = new List<JsonObject>();
        foreach (var x in arr.OfType<JsonObject>())
        {
            if (J.Bool(x, "ok"))
            {
                good++;
                MarkQuarantined(J.Str(x, "id"));
            }
            else if (offerStop && J.Arr(x, "running").Count > 0 && string.IsNullOrEmpty(J.Str(x, "stop_refused"))) running.Add(x);
            else
            {
                if (!string.IsNullOrEmpty(J.Str(x, "stop_refused")))
                {
                    var c = (JsonObject)x.DeepClone();
                    c["info"] = J.Str(x, "info") + ". Ellis does not stop it because " + J.Str(x, "stop_refused") + ".";
                    bad.Add(c);
                }
                else bad.Add(x);
            }
        }
        if (good > 0) S.Notice("low", "Moved " + Fmt.Plural(good, "file") + " to quarantine.");
        foreach (var b in bad.Take(3)) S.Notice("high", "Could not quarantine " + (J.Str(b, "name") is { Length: > 0 } n ? n : J.Str(b, "id")) + ": " + (J.Str(b, "info") is { Length: > 0 } i ? i : "unknown error"));
        if (bad.Count > 3) S.Notice("high", (bad.Count - 3) + " more could not be quarantined.");
        S.Mark("scan", "rtlog", "check", "navn", "overview");
        ItemsChanged?.Invoke();
        _ = S.RefreshState();
        await S.RefreshQuarantine();
        return running;
    }

    public static Task AllowFlow(JsonObject item) => OneClick.Alone("allow", () => AllowNow(item));

    static async Task AllowNow(JsonObject item)
    {
        var ok = await Ui.Confirm("Allow " + J.Str(item, "name") + "?", new object[]
        {
            "Ellis will stop flagging this exact file in scans and real-time protection. If the file changes, it is checked again. You can undo this in Settings.",
            J.Bool(item, "known_malware")
                ? Ui.P("A list or scanner reports this file as malware. Only allow it if you are sure it is a false alarm.", "Critical")
                : Ui.P("Only do this if you trust where the file came from.", "Ink3"),
            Ui.NameList(new[] { (J.Str(item, "name"), (string?)J.Str(item, "level"), (string?)J.Str(item, "path")) }),
        }, "Allow", focusCancel: true);
        if (!ok) return;
        var r = await S.Call("allow_item", item["id"]?.DeepClone());
        if (J.IsErr(r)) { if (J.Str(r, "error") != "cancelled") S.Notice("high", "Could not allow the file: " + J.ErrText(r)); return; }
        item["allowed_level"] = J.Str(item, "level");
        item["allowed"] = true;
        item["level"] = "clean";
        item["verdict"] = "Allowed by you";
        if (S.State != null && r is JsonObject ro && ro["allowed"] != null) S.State["allowed"] = ro["allowed"]!.DeepClone();
        S.Notice("low", J.Str(item, "name") + " is now allowed.");
        S.Mark("scan", "rtlog", "settings");
        ItemsChanged?.Invoke();
    }

    // ================================================================= detail-pane helpers

    public static void ShowInFolder(string path) => _ = OneClick.Alone("show " + path, () => ShowInFolderNow(path));

    static async Task ShowInFolderNow(string path)
    {
        var r = await S.Call("show_in_folder", path);
        if (J.IsErr(r)) S.Notice("medium", "Could not open the folder: " + J.ErrText(r));
    }

    public static async void ReportWrong(JsonObject r)
    {
        var ok = await Ui.Confirm("Report a wrong rating?", new object[] { "This opens the public \"Wrong detection\" form on GitHub in your browser, filled in with this file’s SHA-256 fingerprint, rating and reasons. The file, its name and its folder are not included. Nothing is posted until you check the form and submit it there." }, "Open the form");
        if (!ok) return;
        var reasons = new JsonArray(J.Arr(r, "reasons").OfType<JsonArray>().Select(x => (JsonNode?)new JsonArray(x.Count > 0 ? x[0]?.DeepClone() : null, x.Count > 1 ? x[1]?.DeepClone() : null)).ToArray());
        var res = await S.Call("report_wrong", J.Str(r, "sha256"), J.Str(r, "level"), reasons);
        if (J.IsErr(res)) S.Notice("medium", "Could not open the form: " + J.ErrText(res));
    }

    public static void LookupHash(string? sha) => _ = OneClick.Alone("look up " + sha, () => LookupHashNow(sha));

    static async Task LookupHashNow(string? sha)
    {
        if (sha == null || !Regex.IsMatch(sha, "^[0-9a-fA-F]{64}$")) { S.Notice("medium", "This file has no SHA-256 fingerprint to look up."); return; }
        var r = await S.Call("lookup_hash", sha);
        if (J.IsErr(r)) S.Notice("medium", "Could not open the lookup: " + J.ErrText(r));
    }

    /// <summary>copyBtn(): copies through Ellis (so the clipboard is handled the same way) and says "Copied".</summary>
    public static Button CopyButton(string label, string? text, string style = "Btn")
    {
        var b = new Button { Content = label, Style = Ui.S(style), IsEnabled = !string.IsNullOrEmpty(text) };
        b.Click += async (_, _) =>
        {
            var r = await S.Call("copy_text", text ?? "");
            if (J.IsErr(r)) { S.Notice("high", "Could not copy: " + J.ErrText(r)); return; }
            b.Content = "Copied";
            await Task.Delay(1400);
            b.Content = label;
        };
        return b;
    }

    /// <summary>reasonList(): points (+12 / −5) and the reason, "firm evidence" tagged.</summary>
    public static FrameworkElement ReasonList(JsonArray reasons)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 4, 0, 0) };
        foreach (var x in reasons.OfType<JsonArray>().OrderByDescending(x => Pts(x)))
        {
            int p = (int)Math.Round(Pts(x));
            var g = new Grid { Margin = new Thickness(0, 2, 0, 2) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(40) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var pt = new TextBlock { Text = (p > 0 ? "+" : p < 0 ? "−" : "") + Math.Abs(p), FontSize = 14, FontWeight = FontWeights.SemiBold };
            Ui.Even(pt);
            pt.SetResourceReference(TextBlock.ForegroundProperty, p < 0 ? "Low" : "High");
            if (Ease.Simple) { pt.Text = "•"; g.ColumnDefinitions[0].Width = new GridLength(18); }      // still in the order of their weight
            g.Children.Add(pt);
            var tx = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14 };
            tx.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            tx.Inlines.Add(new System.Windows.Documents.Run(x.Count > 1 ? x[1]?.ToString() ?? "" : ""));
            if (x.Count > 2 && x[2] is JsonValue hv && hv.TryGetValue(out bool hard) && hard)
            {
                var tag = new System.Windows.Documents.Run("  Firm evidence") { FontSize = 12, FontWeight = FontWeights.SemiBold };
                tag.SetResourceReference(System.Windows.Documents.TextElement.ForegroundProperty, "Rust");
                tx.Inlines.Add(tag);
            }
            Grid.SetColumn(tx, 1);
            g.Children.Add(tx);
            sp.Children.Add(g);
        }
        return sp;
    }
    static double Pts(JsonArray x) => x.Count > 0 && x[0] is JsonValue v && v.TryGetValue(out double d) ? d : 0;

    /// <summary>reportBlock(): a "Full report" expander that loads the text report when opened.</summary>
    public static FrameworkElement ReportBlock(JsonNode? id, bool open)
    {
        if (Ease.Simple) return new Border();           // it is a text for experts: rules, points and fingerprints
        var tb = new TextBox
        {
            Text = "Loading report…", IsReadOnly = true, TextWrapping = TextWrapping.Wrap, FontFamily = Ui.Mono, FontSize = 12,
            Height = double.NaN, MinHeight = 60, MaxHeight = 420, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalContentAlignment = VerticalAlignment.Top, Padding = new Thickness(8), Margin = new Thickness(0, 6, 0, 0),
        };
        System.Windows.Automation.AutomationProperties.SetName(tb, "Full report");
        var exp = new Expander { Header = Ui.T("Full report", "HSec", wrap: false), Content = tb, IsExpanded = open, Margin = new Thickness(0, 12, 0, 0) };
        bool loaded = false;
        async void Load()
        {
            if (loaded) return;
            loaded = true;
            if (id == null) { tb.Text = "No report."; return; }
            var key = id.ToString();
            if (!S.ReportCache.TryGetValue(key, out var text))
            {
                var r = await S.Call("report", id.DeepClone());
                var t = J.Str(r, "text");
                bool okR = J.IsOk(r);
                text = r is JsonObject ro && ro["text"] is JsonValue ? t : (!okR ? "Report not available: " + J.ErrText(r) : "Report not available.");
                if (okR)
                {
                    S.ReportCache[key] = text;
                    if (S.ReportCache.Count > 300) S.ReportCache.Remove(S.ReportCache.Keys.First());
                }
            }
            tb.Text = text?.ToString() ?? "";
        }
        if (open)
        {
            var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(160) };      // debounce while arrowing through rows
            t.Tick += (_, _) => { t.Stop(); if (exp.IsLoaded) Load(); };
            t.Start();
        }
        exp.Expanded += (_, _) => Load();
        return exp;
    }

    // ================================================================= daily / weekly from other pages

    /// <summary>openRoutine(): Settings has the daily and weekly checks. Set by the Settings page.</summary>
    public static Action<string>? OpenRoutine;
    /// <summary>Home's "Choose" for the time zone: opens Settings at the time-zone row. Set by the main window.</summary>
    public static Action? OpenTimeZone;
    /// <summary>Opens Settings at the row with this label.</summary>
    public static Action<string>? OpenSetting;

    /// <summary>"today at 14:05", "yesterday (Fri 4 Dec)", "Mon 30 Nov, 5 days ago" (lastDate in app.js).</summary>
    public static string LastDate(string? iso)
    {
        var d0 = Fmt.ToDate(iso);
        if (d0 == null) return "unknown";
        var d = d0.Value;
        var today = DateTime.Today;
        int diff = (int)Math.Round((today - d.Date).TotalDays);
        var date = d.ToString("ddd d MMM", CultureInfo.GetCultureInfo("en-GB")) + (d.Year == today.Year ? "" : " " + d.Year);
        if (diff <= 0) return "today at " + d.ToString("HH:mm");
        if (diff == 1) return "yesterday (" + date + ")";
        return date + ", " + diff + " days ago";
    }
}

/// <summary>
/// Settings changes wait for "Apply changes" (the page's pend/stage/applyPending). Both the Real-time protection
/// page and Settings stage into this one list and show the same apply bar.
/// </summary>
public static class Pending
{
    static Store S => Store.I;
    public static readonly Dictionary<string, JsonNode?> Items = new();
    public static event Action? Changed;
    public static void RaiseChanged() => Changed?.Invoke();
    /// <summary>Raised after Apply or Discard, so pages re-read their controls from the saved settings.</summary>
    public static event Action? Reset;

    public static readonly (string key, string label)[] RtOpts =
    {
        ("rt_files", "New files in Downloads, in the other folders chosen in Settings and in start-up folders"),
        ("rt_processes", "Programs and scripts as they start (checks ones in your user folders and what PowerShell runs)"),
        ("rt_usb", "USB drives when you plug them in (autorun files, shortcut tricks)"),
        ("rt_persistence", "New start-up entries, scheduled tasks, services and forced browser extensions"),
        ("rt_extensions", "Browser extensions: new ones, ones that changed, and ones that behave like malware"),
        ("rt_clickfix", "Commands run from the Run box (the fake-CAPTCHA \"ClickFix\" trick)"),
        ("rt_network", "Unsigned programs from user folders going online, and connections to known malware servers"),
        ("rt_defender", "Microsoft Defender being switched off"),
        ("rt_ransom", "Ransomware watch: many of your documents and photos encrypted, renamed or joined by ransom notes (warns only)"),
        ("tripwire", "Ransomware tripwire: hidden bait files in Documents, Desktop and Pictures"),
        ("auto_quarantine", "Quarantine reported malware automatically (Critical files that a malware list, Microsoft Defender, an online look-up or the marks of a known malware family report)"),
        ("notify", "Windows notifications for Medium risk and above"),
        ("quiet_mode", "Quiet mode: hold notifications while a full-screen game, video or presentation runs (Critical ones still show)"),
    };
    static readonly Dictionary<string, JsonNode?> RtDefault = new() { ["tripwire"] = false };
    public static readonly Dictionary<string, string> DailyNames = new() { ["intel"] = "Threat list update", ["threat"] = "Threat scan", ["quick"] = "Quick scan", ["check"] = "System check", ["updates"] = "App update check" };
    public static readonly Dictionary<string, string> FolderNames = new() { ["downloads"] = "Downloads", ["desktop"] = "Desktop", ["documents"] = "Documents", ["onedrive"] = "OneDrive" };
    public static readonly string[] SecretKeys = { "mb_key", "vt_key" };
    /// <summary>Labels of the other settings (the Settings page registers them so the Apply sheet can name them).</summary>
    public static readonly Dictionary<string, string> Names = new();

    public static JsonNode? Saved(string k)
    {
        var s = J.Obj(S.State, "settings");
        if (s != null && s.ContainsKey(k)) return s[k];
        if (RtDefault.TryGetValue(k, out var d)) return d;
        return RtOpts.Any(o => o.key == k) ? JsonValue.Create(true) : JsonValue.Create("");
    }
    public static JsonNode? Cur(string k) => Items.TryGetValue(k, out var v) ? v : Saved(k);
    public static bool CurBool(string k) => Cur(k) is JsonValue v && v.TryGetValue(out bool b) ? b : Cur(k) is JsonValue v2 && v2.TryGetValue(out string? s) && s != "" && s != "0" && s != "false";
    public static string CurStr(string k) => Cur(k) switch { null => "", JsonValue v when v.TryGetValue(out string? s) => s ?? "", var n => n.ToJsonString() };
    public static bool HasKey(string k) => J.Bool(J.Obj(S.State, "settings"), "has_" + k);

    public static void Stage(string k, object? v)
    {
        var node = EngineClient.ToNode(v);
        if (SecretKeys.Contains(k))
        {
            if (node is JsonValue sv && sv.TryGetValue(out string? s) && s != "") Items[k] = node; else Items.Remove(k);
            Changed?.Invoke();
            return;
        }
        var saved = Saved(k);
        bool same;
        if (node is JsonValue nb && nb.TryGetValue(out bool b)) same = b == (saved is JsonValue svb && (svb.TryGetValue(out bool sb) ? sb : svb.TryGetValue(out string? ss) && ss != "" && ss != "0"));
        else same = JsonNode.DeepEquals(node, saved ?? JsonValue.Create("")) || (node?.ToString() ?? "") == (saved?.ToString() ?? "");
        if (same) Items.Remove(k); else Items[k] = node;
        if (k is "ui_theme" or "ui_accent" or "ui_size" or "ui_buddy") ShowLook();          // the look previews at once; Apply keeps it
        Changed?.Invoke();
    }

    /// <summary>Shows the look, the colour and the text size that are saved or wait for Apply.</summary>
    public static void ShowLook()
    {
        Theme.Apply(CurStr("ui_theme"), CurStr("ui_accent"));
        Buddy.Look(CurBool("ui_buddy"));
        TextSize.Apply(CurStr("ui_size"));
    }

    static string TzName(string? v)
    {
        var tz = J.Obj(S.State, "tz");
        if (string.IsNullOrEmpty(v) || v == "auto") return "Automatic (" + (J.Str(tz, "windows_display") is { Length: > 0 } w ? w : "Windows' time zone") + ")";
        var z = Zones.FirstOrDefault(x => J.Str(x, "key") == v);
        return z != null ? J.Str(z, "display") : v;
    }
    /// <summary>list_time_zones() result, cached (loadZones).</summary>
    public static List<JsonObject> Zones = new();
    public static async Task<List<JsonObject>> LoadZones()
    {
        if (Zones.Count > 0) return Zones;
        var r = await S.Call("list_time_zones");
        if (J.IsOk(r) && J.Arr(r, "zones") is { Count: > 0 } z) Zones = z.OfType<JsonObject>().ToList();
        return Zones;
    }
    public static string ZoneName(string? v) => TzName(v);

    static string Name(string k)
    {
        var opt = RtOpts.FirstOrDefault(o => o.key == k);
        if (opt.key != null) return opt.label;
        if (k == "daily_tasks") return "What the daily check runs";
        if (k == "watch_folders") return "Folders real-time protection watches";
        if (k == "time_zone") return "Time zone for the daily check";
        return Names.TryGetValue(k, out var n) ? n : k;
    }

    public static (string verb, string what) Describe(string k, JsonNode? v)
    {
        var name = Name(k);
        if (v is JsonValue bv && bv.TryGetValue(out bool b)) return (b ? "Turn on" : "Turn off", name);
        var s = v is JsonValue sv && sv.TryGetValue(out string? str) ? str ?? "" : v?.ToJsonString() ?? "";
        if (SecretKeys.Contains(k)) return (s != "" ? (HasKey(k) ? "Change" : "Add") : "Remove", name);
        if (k == "ui_theme") return ("Change", "appearance to " + (s == "legacy" ? "Legacy" : s == "glass" ? "Glass" : s == "modern" ? "Modern" : "Windows"));
        if (k == "ui_accent") return ("Change", "colour to " + (Theme.Accents.FirstOrDefault(a => a.key == s).name ?? s));
        if (k == "ui_view") return ("Change", "to " + (s == "simple" ? "the simple view" : "the view that shows everything"));
        if (k == "ui_size") return ("Change", "text size to " + (TextSize.All.FirstOrDefault(a => a.key == s).name ?? s));
        if (k == "daily_tasks") return ("Change", name + ": " + string.Join(", ", s.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(t => DailyNames.TryGetValue(t, out var dn) ? dn : t)));
        if (k == "time_zone") return ("Change", name + " to " + TzName(s));
        if (k == "watch_folders")
        {
            var f = string.Join(", ", s.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(t => FolderNames.TryGetValue(t, out var fn) ? fn : t));
            return ("Change", name + ": " + (f == "" ? "start-up folders only" : f));
        }
        return ("Change", name);
    }

    /// <summary>saveSetting(): one set_setting call; updates the local copy of the settings.</summary>
    public static async Task<bool> Save(string key, object? value)
    {
        var node = EngineClient.ToNode(value);
        var r = await S.Call("set_setting", key, node?.DeepClone());
        if (J.IsErr(r))
        {
            if (J.Str(r, "error") != "cancelled") S.Notice("high", "Could not save the setting: " + J.ErrText(r));
            return false;
        }
        if (S.State != null)
        {
            if (S.State["settings"] is not JsonObject st) S.State["settings"] = st = new JsonObject();
            if (SecretKeys.Contains(key)) { st["has_" + key] = node is JsonValue v && v.TryGetValue(out string? s) && s != ""; st[key] = ""; }
            else st[key] = node?.DeepClone();
        }
        return true;
    }

    public static Task Apply() => OneClick.Alone("apply", ApplyNow);

    static async Task ApplyNow()
    {
        var items = Items.ToList();
        if (items.Count == 0) return;
        var list = new StackPanel { Margin = new Thickness(0, 4, 0, 0) };
        foreach (var (k, v) in items)
        {
            var (verb, what) = Describe(k, v);
            var t = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 2), FontSize = 14 };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            var vr = new System.Windows.Documents.Run(verb) { FontWeight = FontWeights.SemiBold };
            if (verb == "Turn on") vr.SetResourceReference(System.Windows.Documents.TextElement.ForegroundProperty, "Ok");
            else if (verb is "Turn off" or "Remove") vr.SetResourceReference(System.Windows.Documents.TextElement.ForegroundProperty, "Critical");
            t.Inlines.Add(vr);
            t.Inlines.Add(new System.Windows.Documents.Run(" " + what));
            list.Children.Add(t);
        }
        var ok = await Ui.Confirm(items.Count == 1 ? "Apply this change?" : "Apply these " + items.Count + " changes?",
            new object[] { "Check that this is what you meant to do:", list }, "Yes, apply", focusCancel: true);
        if (!ok) return;
        int failed = 0;
        foreach (var (k, v) in items)
        {
            if (await Save(k, v)) Items.Remove(k); else failed++;
        }
        ShowLook();
        if (failed == 0) S.Notice("low", items.Count == 1 ? "Change applied." : "All " + items.Count + " changes applied.");
        await S.RefreshState();
        Changed?.Invoke();
        Reset?.Invoke();
        S.Mark("settings", "realtime");
    }

    public static void Discard()
    {
        Items.Clear();
        Theme.Apply(J.Obj(S.State, "settings"));
        Changed?.Invoke();
        Reset?.Invoke();
        S.Mark("settings", "realtime");
    }

    /// <summary>The bar shown on Real-time protection and Settings while changes wait: "N changes not applied yet".</summary>
    public static FrameworkElement ApplyBar()
    {
        var bar = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(24, 10, 24, 10), Visibility = Visibility.Collapsed };
        bar.SetResourceReference(Border.BackgroundProperty, "Float");
        bar.SetResourceReference(Border.BorderBrushProperty, "Line3");
        var dp = new DockPanel();
        var apply = Ui.Btn("Apply changes", () => _ = Apply(), "BtnPrimary");
        var discard = Ui.Btn("Discard", Discard);
        discard.Margin = new Thickness(8, 0, 0, 0);
        var btns = new StackPanel { Orientation = Orientation.Horizontal };
        btns.Children.Add(apply); btns.Children.Add(discard);
        DockPanel.SetDock(btns, Dock.Right);
        dp.Children.Add(btns);
        var n = Ui.T("", "Body", wrap: false);
        n.VerticalAlignment = VerticalAlignment.Center;
        n.FontWeight = FontWeights.SemiBold;
        Ui.Live(n);
        dp.Children.Add(n);
        bar.Child = dp;
        void Upd()
        {
            int c = Items.Count;
            bar.Visibility = c > 0 ? Visibility.Visible : Visibility.Collapsed;
            var said = c == 1 ? "1 change not applied yet" : c + " changes not applied yet";
            if (c > 0) Ui.Say(n, said); else n.Text = said;
        }
        Changed += Upd;
        Upd();
        return bar;
    }
}
