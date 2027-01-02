// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;

namespace Ellis.Views;

/// <summary>Gatekeeper, Rewind, updates, threat lists and keys, the allow list, appearance, data and about.</summary>
public sealed partial class SettingsView
{
    // ================================================================= Gatekeeper (trial)

    TextBlock _gateState = null!;

    void BuildGate()
    {
        var f = Section("Gatekeeper (trial)");
        _gateState = Hint("Not checked yet.");
        Ui.Live(_gateState);
        Row(f, "Pause risky programs and ask me", new[]
        {
            "Works on every program that starts from a folder outside Windows and Program Files. That is Downloads and Desktop, and also many apps that are installed only for you. A program with a valid signature continues as soon as the signature is checked. **Watch only** pauses nothing and writes in the log file what it would have done. **Pause and ask** pauses a program as it starts, for at most 3 seconds, while it is scanned. If the scan takes longer than 3 seconds, the program goes on; it is paused again only if the finished scan rates it High or Critical or can't check it. If it is rated High or Critical, or can't be checked, it stays paused and Ellis asks you, with the reasons: **Allow** (asked twice) lets it carry on and it is not paused again; **Block** closes it and any other running copy of it, so unsaved work in it is lost, and stops the file from being started until you unblock it on the Blocked programs page.",
            "Ellis could be completely wrong about a program: safe programs sometimes look like malware. That is why it asks instead of deciding, and why nothing is deleted.",
            "The limits: Ellis notices a program a moment after it has started (up to about 0.2 seconds), so this is a pause, not a block before the first instruction. It can't pause a program that was started as administrator, because Ellis runs without administrator rights, or more than 8 programs at once. Ellis still checks such a program and warns you if it is risky, but it keeps running. Programs started from a network share are not looked at. Everything paused continues by itself when real-time protection is turned off.",
        }, Sel("gatekeeper", "Pause risky programs and ask me", ("off", "Off"), ("watch", "Watch only"), ("block", "Pause and ask")),
        _gateState, new Border { Margin = new Thickness(0, 8, 0, 0), Child = Ui.Row(Small("Open Blocked programs", () => S.Go("blocked"))) });
    }

    /// <summary>A line of .rewind-files: the name (path as tooltip) and buttons.</summary>
    static FrameworkElement FileLine(string path, string text, params UIElement[] right)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var name = Ui.T(text, null, 14, wrap: false);
        name.ToolTip = path;
        name.VerticalAlignment = VerticalAlignment.Center;
        g.Children.Add(name);
        int c = 1;
        foreach (var r in right)
        {
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            if (r is FrameworkElement fe) { fe.Margin = new Thickness(8, 0, 0, 0); fe.VerticalAlignment = VerticalAlignment.Center; }
            Grid.SetColumn(r, c++);
            g.Children.Add(r);
        }
        var b = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(0, 6, 0, 6), Child = g };
        b.SetResourceReference(Border.BorderBrushProperty, "Line2");
        return b;
    }

    async Task RenderGate()
    {
        await S.RefreshGate();
        DrawGate();
    }

    /// <summary>The line under the setting, from what is known now. It must not ask the engine: the answer draws it.</summary>
    void DrawGate()
    {
        var r = S.Gate;
        if (r == null) return;
        var mode = J.Str(r, "mode");
        int held = S.GateHeld, locked = S.GateLocked;
        var parts = new List<string>();
        if (mode == "off") parts.Add("Off.");
        else if (!J.Bool(r, "realtime_on")) parts.Add("Real-time protection is off, so Gatekeeper is not running.");
        else if (!J.Bool(r, "programs_watch")) parts.Add("The watch on programs that start is off, so Gatekeeper is not running.");
        else parts.Add(mode == "block" ? "On: it pauses risky programs and asks you." : "Watching only: nothing is paused. The log file says what it would have done: Data and about, Data folder, Open log file.");
        if (J.Str(r, "error") is { Length: > 0 } err) parts.Add("It has a problem: " + err);
        if (held > 0) parts.Add(held == 1 ? "One program is paused and waiting for your answer." : held + " programs are paused and waiting for your answer.");
        if (locked > 0) parts.Add(locked == 1 ? "One program is blocked." : locked + " programs are blocked.");
        Ui.Say(_gateState, Ease.Plain(string.Join(" ", parts)));
    }

    // ================================================================= Rewind (trial)

    TextBlock _rwState = null!, _rwPlan = null!, _rwNote = null!;
    ComboBox _rwSpan = null!;
    Button _rwLook = null!, _rwRestore = null!, _rwResume = null!, _rwClear = null!;
    Border _rwOneRow = null!;
    StackPanel _rwFiles = null!;
    TextBox _rwFind = null!;

    void BuildRewind()
    {
        var f = Section("Rewind (trial)");
        Row(f, "Keep earlier versions of my documents and pictures", new[]
        {
            "While real-time protection is on, Ellis copies changed files from Documents, Desktop and Pictures into its own folder on this PC about every half hour, and often a few minutes after you save them, so they can be put back after ransomware. Nothing is sent anywhere. The copies are not encrypted and count toward the size below. It saves the usual kinds of documents, pictures, text, music and video files, not every kind. Camera RAW photos (unless you turn them on below), files kept only in the cloud and files over 256 MB are left out. Of each file it keeps 5 versions, and more only while they are less than 7 days old. Saving stops by itself when the ransomware watch raises an alarm. This is new: keep your backups or OneDrive version history as well.",
        }, Chk("rewind", "Keep earlier versions of my documents and pictures"));
        Row(f, "Save camera RAW photos too", new[]
        {
            "RAW photos (DNG, CR2, CR3, NEF, ARW, RAF, ORF, RW2) are often 20 to 60 MB each, so choose a larger size below first. They get at most half of it, so that they cannot push out your documents. Those that no longer fit are not saved. Turning this off keeps the copies saved so far.",
        }, Chk("rewind_raw", "Save camera RAW photos too"));
        Row(f, "Disk space Rewind may use", new[]
        {
            "When it is full, versions replaced more than 7 days ago go first, then the copies of files that were deleted or moved away more than 30 days ago. The newest saved version of a file you still have is never removed to make room. The last fifth is kept for files that already have a saved version.",
        }, Sel("rewind_cap", "Disk space Rewind may use", ("1", "1 GB"), ("2", "2 GB"), ("5", "5 GB"), ("10", "10 GB"), ("20", "20 GB")));

        _rwState = Hint("Not checked yet.");
        Ui.Live(_rwState);
        _rwPlan = Hint("");
        _rwPlan.Visibility = Visibility.Collapsed;
        _rwSpan = new ComboBox { MinWidth = 110 };
        AutomationProperties.SetName(_rwSpan, "How far back to go");
        foreach (var (v, t) in new[] { (10, "10 minutes"), (60, "1 hour"), (1440, "1 day"), (10080, "7 days") })
            _rwSpan.Items.Add(new ComboBoxItem { Content = t, Tag = v, IsSelected = v == 60 });
        _rwSpan.SelectionChanged += (_, _) => { _rwRestore.Visibility = Visibility.Collapsed; _rwPlan.Visibility = Visibility.Collapsed; };
        _rwLook = Small("See what can be put back", RewindLook);
        _rwRestore = Small("Put back…", RewindRestore);
        _rwResume = Small("Save again…", RewindResume);
        _rwClear = Small("Delete saved versions…", RewindClear);
        _rwRestore.Visibility = _rwResume.Visibility = _rwClear.Visibility = Visibility.Collapsed;
        Row(f, "Saved versions", Array.Empty<string>(), Ui.Row(_rwSpan, _rwLook, _rwRestore, _rwResume, _rwClear), _rwState, _rwPlan);

        _rwFiles = new StackPanel { Margin = new Thickness(0, 8, 0, 0) };
        _rwNote = Hint("");
        _rwNote.Visibility = Visibility.Collapsed;
        _rwFind = new TextBox { Tag = "File name", MinWidth = 160, Width = 200 };
        AutomationProperties.SetName(_rwFind, "Put back one file");
        _rwFind.KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Enter) { e.Handled = true; RewindFind(); } };
        _rwOneRow = Row(f, "Put back one file", new[]
        {
            "Type part of a file's name, pick which saved version you want, then press Put back. Windows asks you to confirm, and Ellis keeps what it replaces.",
        }, Ui.Row(_rwFind, Small("Find", RewindFind)), _rwFiles, _rwNote);
        _rwOneRow.Visibility = Visibility.Collapsed;
    }

    int RwSpan() => _rwSpan.SelectedItem is ComboBoxItem it ? (int)it.Tag : 60;

    static string SecTime(JsonObject? o, string k) => Fmt.TimeOf(JsonValue.Create((J.Num(o, k) ?? 0) * 1000));

    async Task RenderRewind()
    {
        var r = await S.Call("rewind_status");
        if (J.IsErr(r)) { Ui.Say(_rwState, J.ErrText(r)); return; }
        bool exists = J.Bool(r, "exists"), on = J.Bool(r, "on");
        var parts = new List<string>();
        if (!exists) parts.Add(on ? "Nothing saved yet. The first run starts within a minute of real-time protection being on." : "Off. Nothing is saved.");
        else parts.Add(Fmt.Num(J.Long(r, "files")) + " files, " + Fmt.Num(J.Long(r, "versions")) + " versions, " + Fmt.Human(J.Num(r, "used")) + " of " + Fmt.Human(J.Num(r, "cap")) + " used.");
        if (on && !J.Bool(r, "realtime_on")) parts.Add("Real-time protection is off, so nothing new is being saved.");
        if (J.Bool(r, "busy")) parts.Add("Saving now.");
        else if ((J.Num(r, "last") ?? 0) != 0 && exists) parts.Add("Last saved " + SecTime(r as JsonObject, "last") + ".");
        if (J.Bool(r, "frozen"))
        {
            var inc = J.Obj(r, "incident");
            parts.Add("Saving stopped when the ransomware watch raised an alarm" + (inc != null ? " at " + SecTime(inc, "at") : "") + ". Time spans below count back from that alarm.");
        }
        if (J.Long(r, "full") > 0) parts.Add("Full: " + Fmt.Num(J.Long(r, "full")) + " new or changed files were not saved.");
        if (exists && !on) parts.Add("Rewind is off; what was saved is kept until you delete it.");
        Ui.Say(_rwState, Ease.Plain(string.Join(" ", parts)));
        var vis = exists ? Visibility.Visible : Visibility.Collapsed;
        _rwLook.Visibility = vis;
        _rwSpan.Visibility = vis;
        _rwResume.Visibility = J.Bool(r, "frozen") ? Visibility.Visible : Visibility.Collapsed;
        _rwClear.Visibility = vis;
        _rwOneRow.Visibility = vis;
        if (!exists) { _rwRestore.Visibility = Visibility.Collapsed; _rwPlan.Visibility = Visibility.Collapsed; }
    }

    void ShowPlan(string text) { _rwPlan.Visibility = Visibility.Visible; _rwPlan.Text = text; }

    async void RewindLook()
    {
        var r = await S.Call("rewind_plan", RwSpan());
        if (J.IsErr(r)) { ShowPlan(J.ErrText(r)); _rwRestore.Visibility = Visibility.Collapsed; return; }
        long restore = J.Long(r, "restore");
        var start = SecTime(r as JsonObject, "start");
        var names = J.Arr(r, "sample").Take(8).Select(p => Fmt.BaseOf(p?.ToString())).ToList();
        // said in both cases: what is not put back, and why
        var rest = (J.Long(r, "newer") > 0 ? " For " + Fmt.Num(J.Long(r, "newer")) + " of them a newer version is saved too, but Ellis can't tell whether it is undamaged; you can pick it under Put back one file." : "")
            + (J.Long(r, "no_version") > 0 ? " " + Fmt.Num(J.Long(r, "no_version")) + " changed files have no version from before then; look under Put back one file for a later one." : "")
            + (J.Long(r, "whole") > 0 ? " " + Fmt.Num(J.Long(r, "whole")) + " changed files are undamaged and are left alone." : "")
            + (J.Long(r, "changed_since") > 0 ? " " + Fmt.Num(J.Long(r, "changed_since")) + " files changed after the alarm are left alone." : "");
        ShowPlan(restore > 0
            ? Fmt.Num(restore) + " files changed since " + start + " have an earlier version (" + Fmt.Human(J.Num(r, "bytes")) + "): "
              + string.Join(", ", names) + (restore > names.Count ? " and " + Fmt.Num(restore - names.Count) + " more" : "") + "." + rest
              + " Nothing has been changed yet."
            : "There is nothing to put back for files changed since " + start + "." + rest);
        _rwRestore.Visibility = restore > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    async void RewindRestore()
    {
        var r = await S.Call("rewind_restore", RwSpan());
        if (J.IsOk(r))
        {
            long failed = J.Long(r, "failed_count");
            S.Notice(failed > 0 ? "medium" : "info", "Put back " + Fmt.Num(J.Long(r, "restored")) + " files."
                + (failed > 0 ? " " + Fmt.Num(failed) + " could not be put back: " + string.Join("; ", J.Arr(r, "failed").Take(3).Select(x => x?.ToString() ?? "")) : ""));
            _rwRestore.Visibility = Visibility.Collapsed;
            _rwPlan.Visibility = Visibility.Collapsed;
        }
        else if (J.Str(r, "error") != "cancelled") S.Notice("medium", J.ErrText(r));
        _ = RenderRewind();
    }

    async void RewindFind()
    {
        var r = await S.Call("rewind_files", _rwFind.Text.Trim());
        if (J.IsErr(r)) { _rwFiles.Children.Clear(); _rwNote.Visibility = Visibility.Visible; _rwNote.Text = J.ErrText(r); return; }
        var shown = J.Arr(r, "files").OfType<JsonObject>().Take(30).ToList();
        _rwFiles.Children.Clear();
        foreach (var fo in shown)
        {
            var path = J.Str(fo, "path");
            var sel = new ComboBox { MinWidth = 150 };
            AutomationProperties.SetName(sel, "Saved version of " + path);
            foreach (var v in J.Arr(fo, "versions").OfType<JsonObject>())
                sel.Items.Add(new ComboBoxItem { Content = DayTime(JsonValue.Create((J.Num(v, "taken") ?? 0) * 1000), false) + " · " + Fmt.Human(J.Num(v, "size")), Tag = v["taken"]?.DeepClone() });
            if (sel.Items.Count > 0) sel.SelectedIndex = 0;
            var btn = Small("Put back…", async () =>
            {
                if (sel.SelectedItem is not ComboBoxItem it) return;
                var res = await S.Call("rewind_restore_one", path, ((JsonNode?)it.Tag)?.DeepClone());
                if (J.IsOk(res)) { S.Notice("info", "Put back " + Fmt.BaseOf(path) + "."); RewindFind(); }
                else if (J.Str(res, "error") != "cancelled") S.Notice("medium", J.ErrText(res));
            });
            var segs = path.Split('\\');
            _rwFiles.Children.Add(FileLine(path, string.Join("\\", segs.Skip(Math.Max(0, segs.Length - 2))), sel, btn));
        }
        long total = J.Long(r, "total");
        _rwNote.Visibility = Visibility.Visible;
        _rwNote.Text = total == 0 ? "No saved file matches that."
            : total > shown.Count ? "Showing the " + shown.Count + " most recently changed of " + Fmt.Num(total) + ". Type more of the name to narrow it down."
            : total + (total == 1 ? " file." : " files.");
    }

    async void RewindResume()
    {
        var r = await S.Call("rewind_resume");
        if (J.IsErr(r) && J.Str(r, "error") != "cancelled") S.Notice("medium", J.ErrText(r));
        _ = RenderRewind();
    }

    async void RewindClear()
    {
        var r = await S.Call("rewind_clear");
        if (J.IsOk(r)) S.Notice("info", Ease.Plain("All saved versions were deleted and Rewind is off."));
        else if (J.Str(r, "error") != "cancelled") S.Notice("medium", J.ErrText(r));
        if (J.IsOk(r) || J.Str(r, "error") != "cancelled")
        {
            // Ellis has switched Rewind off: the box must say so at once, or ticking it again would change nothing
            await S.RefreshState();
            if (Pending.Items.ContainsKey("rewind")) Pending.Stage("rewind", Pending.CurBool("rewind"));
        }
        _ = RenderRewind();
    }

    // ================================================================= Updates

    TextBlock _updStatus = null!, _updNotesText = null!;
    Button _updCheck = null!, _updInstall = null!;
    Expander _updNotes = null!;
    bool _updChecking;
    int? _updPct;
    string _updError = "";

    void BuildUpdates()
    {
        var f = Section("Updates");
        _updStatus = Status();
        _updCheck = Small("Check for updates", UpdateCheck);
        _updInstall = Small("Update now", UpdateInstall, primary: true);
        _updInstall.ToolTip = "Downloads the new version from GitHub, checks it, and opens its Setup.";
        _updInstall.Visibility = Visibility.Collapsed;
        var ctl = new StackPanel();
        _updStatus.Margin = new Thickness(0, 0, 0, 8);
        ctl.Children.Add(_updStatus);
        ctl.Children.Add(Ui.Row(_updCheck, _updInstall));
        Row(f, "Ellis version", new[]
        {
            "Checks the official Ellis releases on GitHub. A new version is downloaded only when you choose; a newer Aegis detection model is downloaded with the check. Setup runs only after the installer matches the SHA-256 published with that release. GitHub sees your internet address; nothing about your files is sent.",
        }, ctl);
        Row(f, "Check automatically", new[]
        {
            "Once a day while Ellis is running, and again after an hour if a check fails. It waits while you are on mobile data or a metered connection, on battery saver, in a full-screen game or video, or while a scan runs. **Install automatically** updates silently only if you have already agreed to the same rules; if a new version changes them, Setup opens so you can read them first. It does not install by itself while a program that Gatekeeper paused is waiting for your answer. Before installing, Ellis checks that the download is the file in the official GitHub release (its SHA-256). It cannot check who published that release, because Ellis is not code-signed, so anyone who took over the project's GitHub account could publish an update. **Tell me** leaves the decision with you.",
        }, Sel("update_check", "Check automatically", ("off", "Off"), ("notify", "Tell me"), ("auto", "Install automatically")));
        _updNotesText = new TextBlock { TextWrapping = TextWrapping.Wrap, FontFamily = Ui.Mono, FontSize = 12, Margin = new Thickness(10) };
        _updNotesText.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        var box = Ui.Small(new Border { BorderThickness = new Thickness(1), Margin = new Thickness(0, 10, 0, 0), Child = new ScrollViewer { Content = _updNotesText, MaxHeight = 320, VerticalScrollBarVisibility = ScrollBarVisibility.Auto } });
        box.SetResourceReference(Border.BackgroundProperty, "Paper");
        box.SetResourceReference(Border.BorderBrushProperty, "Line");
        _updNotes = new Expander { Header = Ui.T("What's new", null, 14, "Rust"), Content = box, Margin = new Thickness(0, 12, 0, 4), Visibility = Visibility.Collapsed };
        f.Children.Add(_updNotes);
    }

    void RenderUpdate()
    {
        if (S.State == null) return;
        var u = J.Obj(S.State, "update");
        var info = J.Obj(u, "info");
        bool busy = J.Bool(u, "busy");
        _updCheck.IsEnabled = !busy;
        _updCheck.Content = _updChecking ? "Checking…" : "Check for updates";
        bool newer = info != null && J.Bool(info, "newer");
        _updInstall.Visibility = newer && J.Bool(info, "can_install") ? Visibility.Visible : Visibility.Collapsed;
        _updInstall.IsEnabled = !busy;
        _updInstall.Content = J.Bool(u, "busy") ? (_updPct != null ? "Downloading… " + _updPct + "%" : "Downloading…") : "Update now";
        var t = _updStatus;
        t.Inlines.Clear();
        t.Inlines.Add(new Run("This is Ellis " + Setup.Inst.Called(J.Str(S.State, "version")) + "."));
        if (info != null && J.Bool(info, "ok") && newer)
        {
            t.Inlines.Add(new Run(" Ellis " + Setup.Inst.Called(J.Str(info, "latest")) + " is available."));
            if (!J.Bool(info, "can_install"))
            {
                t.Inlines.Add(new Run(" "));
                var link = new Hyperlink(new Run("Open the release page")) { Cursor = System.Windows.Input.Cursors.Hand };
                link.SetResourceReference(TextElement.ForegroundProperty, "Rust");
                link.Click += async (_, _) => { var r = await S.Call("open_release_page"); if (J.IsErr(r)) { _updError = J.ErrText(r); RenderUpdate(); } };
                t.Inlines.Add(link);
                t.Inlines.Add(new Run("."));
            }
        }
        else if (info != null && J.Bool(info, "ok")) t.Inlines.Add(new Run(J.Str(u, "error") != "" ? " It was up to date at the last check that worked." : " It is up to date."));
        if (J.Str(u, "checked") is { Length: > 0 })
        {
            t.Inlines.Add(new LineBreak());
            t.Inlines.Add(Colored("Last checked " + DayTime(u!["checked"], false) + ".", "Ink3"));
        }
        var failed = _updError != "" ? _updError : J.Str(u, "error") != "" && !_updChecking ? "The last try failed: " + J.Str(u, "error") : "";
        if (failed != "") { t.Inlines.Add(new LineBreak()); t.Inlines.Add(Colored(failed, "Critical")); }
        var notes = J.Str(info, "notes");
        _updNotes.Visibility = newer && notes != "" ? Visibility.Visible : Visibility.Collapsed;
        _updNotesText.Text = notes;
    }

    async void UpdateCheck()
    {
        _updChecking = true;
        _updError = "";
        RenderUpdate();
        var r = await S.Call("update_check");
        _updChecking = false;
        if (J.IsErr(r)) _updError = "Could not check: " + J.ErrText(r);
        else if (S.State != null)
        {
            var u = (J.Obj(S.State, "update")?.DeepClone() as JsonObject) ?? new JsonObject();
            u["info"] = r.DeepClone();
            u["error"] = "";
            u["checked"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
            S.State["update"] = u;
        }
        RenderUpdate();
    }

    /// <summary>updateInstall() in app.js: the engine downloads Ellis-Setup-&lt;version&gt;.exe from the release, checks its
    /// SHA-256 against the release's SHA256.txt, and starts it. Setup shows the rules, closes Ellis and installs.</summary>
    void UpdateInstall()
    {
        if (Pending.Items.Count > 0) { S.Notice("medium", "Apply or discard your changes first: the update closes Ellis, and they would be lost."); return; }
        _ = OneClick.Alone("update", UpdateInstallNow);
    }

    async Task UpdateInstallNow()
    {
        var info = J.Obj(J.Obj(S.State, "update"), "info");
        if (info == null || !J.Bool(info, "newer")) return;
        var ok = await Ui.Confirm("Update to Ellis " + Setup.Inst.Called(J.Str(info, "latest")) + "?", new object?[]
        {
            "Ellis downloads the installer from GitHub and checks it against the SHA-256 published with the release. Then Setup opens: it shows the rules, closes Ellis, and installs the update. Your settings, quarantine and history are kept.",
        }, "Download and update");
        if (!ok) return;
        _updError = "";
        _updPct = null;
        if (S.State != null && J.Obj(S.State, "update") is JsonObject u0) u0["busy"] = true;
        RenderUpdate();
        var r = await S.Call("update_install");
        _updPct = null;
        // an answer without a download (a scan is running) sends no event that takes "Downloading…" away again
        if (J.Obj(S.State, "update") is JsonObject u1) u1["busy"] = false;
        if (J.IsErr(r)) _updError = J.ErrText(r);
        else S.Notice("low", "Setup for Ellis " + Setup.Inst.Called(J.Str(r, "version")) + " is opening. Follow its steps to finish the update.");
        RenderUpdate();
    }

    // ================================================================= Threat lists and keys

    TextBlock _intelStatus = null!;
    Button _intelBtn = null!;
    bool _intelBusy;
    readonly Dictionary<string, KeyRow> _keys = new();

    void BuildIntel()
    {
        var f = Section("Threat lists and keys");
        Pending.Names["mb_key"] = "abuse.ch Auth-Key";
        Pending.Names["vt_key"] = "VirusTotal API key";
        _keys["mb_key"] = new KeyRow("mb_key", "abuse.ch Auth-Key");
        Row(f, "abuse.ch Auth-Key", new[]
        {
            "Optional and free from auth.abuse.ch. Turns on the threat lists below and MalwareBazaar look-ups. Stored encrypted by Windows for your user account.",
        }, _keys["mb_key"].Root);

        _intelStatus = Status();
        _intelStatus.Margin = new Thickness(0, 0, 0, 8);
        _intelBtn = Small("Update now", IntelUpdate);
        var ctl = new StackPanel();
        ctl.Children.Add(_intelStatus);
        ctl.Children.Add(Ui.Row(_intelBtn));
        Row(f, "Threat lists", new[]
        {
            "The newest malware fingerprints (MalwareBazaar), malware links (URLhaus), and malware sites and control servers with the family's name (ThreatFox). Scans, Check a link and real-time protection use them. Only the lists are downloaded. abuse.ch sees your key and internet address; nothing about your files is sent.",
        }, ctl);
        Row(f, "Update threat lists automatically", new[]
        {
            "Every 6 hours while Ellis is running, starting 5 minutes after it opens. It waits while you are on mobile data or a metered connection, on battery saver, in a full-screen game or video, or while a scan runs.",
        }, Chk("auto_intel", "Update threat lists automatically"));
        _keys["vt_key"] = new KeyRow("vt_key", "VirusTotal API key");
        Row(f, "VirusTotal API key", new[]
        {
            "Optional. A free personal key from virustotal.com, used by Online reputation look-ups. Free keys are for personal, non-commercial use only (4 look-ups a minute, 500 a day). VirusTotal sees the fingerprints you look up.",
        }, _keys["vt_key"].Root);
    }

    void RenderIntel()
    {
        if (S.State == null) return;
        var s = J.Obj(S.State, "settings");
        var it = J.Obj(S.State, "intel");
        bool has = J.Bool(s, "has_mb_key");
        _intelBtn.IsEnabled = has && !_intelBusy;
        _intelBtn.Content = _intelBusy ? "Updating…" : "Update now";
        var t = _intelStatus;
        t.Inlines.Clear();
        bool updated = it?["updated"] is JsonValue uv && !(uv.TryGetValue(out string? us) && string.IsNullOrEmpty(us));
        if (!has) t.Inlines.Add(new Run("Add your abuse.ch key above (and apply it) to turn this on."));
        else if (updated)
        {
            long dom = J.Long(it, "domains"), c2 = J.Long(it, "c2");
            t.Inlines.Add(new Run(Fmt.Num(J.Long(it, "hashes")) + " malware fingerprints, " + Fmt.Num(J.Long(it, "urls")) + " malware links"
                + (dom > 0 || c2 > 0 ? ", " + Fmt.Num(dom) + " malware sites and " + Fmt.Num(c2) + " control servers" : "")
                + " on file. Updated " + DayTime(it!["updated"], false) + "."));
        }
        else t.Inlines.Add(new Run("Not downloaded yet. Press Update now, or run the weekly check."));
        if (J.Str(it, "error") is { Length: > 0 } err) { t.Inlines.Add(new LineBreak()); t.Inlines.Add(Colored("Last try: " + err, "Critical")); }
        var feeds = J.Obj(it, "feeds");
        if (has && feeds != null && feeds.Count > 0)
        {
            t.Inlines.Add(new LineBreak());
            int i = 0;
            foreach (var (name, fn) in feeds)
            {
                if (i++ > 0) t.Inlines.Add(new Run(" · "));
                var fe = J.Str(fn, "error");
                var okv = fn is JsonObject fo ? fo["ok"] : null;
                bool okSet = okv is JsonValue ov && !(ov.TryGetValue(out bool ob) && !ob) && !(ov.TryGetValue(out string? os) && string.IsNullOrEmpty(os));
                t.Inlines.Add(Colored(name + ": " + (fe != "" ? "failed (" + fe + ")" : okSet ? (fn is JsonObject fp && fp["part"] is JsonValue pv && pv.TryGetValue(out bool part) && part ? "only a part came " : "OK ") + DayTime(okv, false) : "not yet"), fe != "" ? "Critical" : "Ink3"));
            }
        }
    }

    async void IntelUpdate()
    {
        _intelBusy = true;
        RenderIntel();
        var r = await S.Call("intel_update");
        _intelBusy = false;
        if (S.State != null && r is JsonObject ro && ro.ContainsKey("hashes"))
        {
            var it = new JsonObject
            {
                ["hashes"] = ro["hashes"]?.DeepClone(), ["urls"] = ro["urls"]?.DeepClone(), ["updated"] = ro["updated"]?.DeepClone(),
                ["checked"] = ro["checked"]?.DeepClone(), ["error"] = J.Str(ro, "error"),
            };
            foreach (var k in new[] { "domains", "c2", "feeds" }) if (ro[k] != null) it[k] = ro[k]!.DeepClone();
            S.State["intel"] = it;
        }
        RenderIntel();
        if (J.IsErr(r)) S.Notice("medium", "Could not update the threat lists: " + J.ErrText(r));
        else S.Notice("low", "Threat lists updated: " + Fmt.Num(J.Long(r, "hashes")) + " malware fingerprints and " + Fmt.Num(J.Long(r, "urls")) + " malware links on file.");
    }

    /// <summary>An API key row (renderKeyRow): the key never comes back from Ellis. Typing stages a new key, Show
    /// reveals what was typed, Remove stages '' (forget the saved key).</summary>
    sealed class KeyRow
    {
        readonly string _k;
        readonly PasswordBox _pw = new() { FontFamily = Ui.Mono, FontSize = 12 };
        readonly TextBox _tb = new() { FontFamily = Ui.Mono, FontSize = 12, Visibility = Visibility.Collapsed };
        readonly TextBlock _ph = new() { Margin = new Thickness(9, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false, TextTrimming = TextTrimming.CharacterEllipsis, FontSize = 12 };
        readonly Button _show, _remove;
        bool _guard, _revealed;
        public readonly FrameworkElement Root;

        public KeyRow(string k, string label)
        {
            _k = k;
            AutomationProperties.SetName(_pw, label);
            AutomationProperties.SetName(_tb, label);
            _ph.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            _pw.PasswordChanged += (_, _) =>
            {
                if (_guard) return;
                _guard = true; _tb.Text = _pw.Password; _guard = false;
                Pending.Stage(_k, _pw.Password.Trim());
                Placeholder();
            };
            _tb.TextChanged += (_, _) =>
            {
                if (_guard) return;
                _guard = true; _pw.Password = _tb.Text; _guard = false;
                Pending.Stage(_k, _tb.Text.Trim());
                Placeholder();
            };
            _show = Ui.Btn("Show", () => Reveal(!_revealed, true), "BtnSmall");
            _remove = Ui.Btn("Remove", () => { Pending.Items[_k] = JsonValue.Create(""); NudgePending(); }, "BtnSmall");
            _remove.Visibility = Visibility.Collapsed;
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 120 });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.Children.Add(_pw);
            g.Children.Add(_tb);
            g.Children.Add(_ph);
            AutomationProperties.SetHelpText(_show, label);
            AutomationProperties.SetHelpText(_remove, label);
            _show.Margin = new Thickness(6, 0, 0, 0);
            _remove.Margin = new Thickness(6, 0, 0, 0);
            Grid.SetColumn(_show, 1);
            Grid.SetColumn(_remove, 2);
            g.Children.Add(_show);
            g.Children.Add(_remove);
            Root = g;
        }

        void Reveal(bool show, bool focus)
        {
            _revealed = show;
            _pw.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
            _tb.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            _show.Content = show ? "Hide" : "Show";
            AutomationProperties.SetItemStatus(_show, show ? "pressed" : "");
            if (focus) { if (show) { _tb.Focus(); _tb.CaretIndex = _tb.Text.Length; } else _pw.Focus(); }
        }

        void Placeholder() => _ph.Visibility = _pw.Password.Length == 0 ? Visibility.Visible : Visibility.Collapsed;

        public void Render()
        {
            bool pending = Pending.Items.TryGetValue(_k, out var v);
            var sv = v is JsonValue jv && jv.TryGetValue(out string? s) ? s ?? "" : "";
            bool removing = pending && sv == "";
            var staged = pending ? sv : "";
            bool focused = _pw.IsKeyboardFocusWithin || _tb.IsKeyboardFocusWithin;
            if ((!focused || staged == "") && _pw.Password != staged)       // once applied, the key leaves the box even if it has focus
            {
                _guard = true; _pw.Password = staged; _tb.Text = staged; _guard = false;
            }
            if (staged == "" && _revealed) Reveal(false, false);
            bool has = Pending.HasKey(_k);
            _ph.Text = removing ? "Will be removed when you apply" : has ? "Saved and hidden. Type a new key to replace it." : "";
            Placeholder();
            _remove.Visibility = has && !removing ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    // ================================================================= Allowed files and folders

    StackPanel _allowList = null!;
    Button _allowFolder = null!;

    void BuildAllowed()
    {
        var f = Section("Allowed files and folders");
        _allowList = new StackPanel();
        var ctl = new StackPanel();
        ctl.Children.Add(new ScrollViewer { Content = _allowList, MaxHeight = 220, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Margin = new Thickness(0, 0, 0, 8) });
        ctl.Children.Add(Ui.Row(_allowFolder = Small("Allow a folder…", AllowFolder)));
        Row(f, "Trusted by you", new[]
        {
            "Scans and real-time protection skip these. A file is trusted by its fingerprint, so if it changes it is checked again. To allow a file, select it in scan results and press Allow.",
        }, ctl);

        _launchers = new TextBox { Tag = "Example, Inc.", MaxLength = 512 };
        AutomationProperties.SetName(_launchers, "Trusted command launchers");
        Pending.Names["trusted_launchers"] = "Trusted command launchers";
        _launchers.TextChanged += (_, _) => { if (!_sync) Pending.Stage("trusted_launchers", _launchers.Text.Trim()); };
        Row(f, "Trusted command launchers", new[]
        {
            "Optional. Signer names of programs you trust to run commands, such as a coding assistant you use, exactly as Windows shows them, separated by \";\". A Medium \"suspicious command\" alert from them shows as Info instead. Commands that tamper with antivirus, delete backups, read saved logins, add a user or clear logs are always shown at their real level. Empty by default.",
        }, _launchers);
    }

    void RenderAllowed()
    {
        using var keep = Ui.KeepKeyboard(_allowList, () => _allowFolder);
        _allowList.Children.Clear();
        var list = J.Arr(S.State, "allowed").OfType<JsonObject>().ToList();
        if (list.Count == 0) { _allowList.Children.Add(Ui.T("Nothing allowed yet.", null, 12, "Ink3")); return; }
        foreach (var x in list)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var kind = new TextBlock { Text = J.Str(x, "kind") == "folder" ? "Folder" : "File", FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0), MinWidth = 48 };
            kind.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            g.Children.Add(kind);
            var path = J.Str(x, "path");
            var p = Ui.Mid(path, true);
            p.ToolTip = path + (J.Str(x, "sha256") is { Length: > 0 } sha ? "\nSHA-256 " + sha : "");
            p.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(p, 1);
            g.Children.Add(p);
            var rm = Ui.Link("Remove", () => AllowRemove(x));
            rm.Margin = new Thickness(8, 0, 0, 0);
            AutomationProperties.SetHelpText(rm, path != "" ? path : J.Str(x, "name"));
            Grid.SetColumn(rm, 2);
            g.Children.Add(rm);
            var b = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 4, 0, 4), Child = g };
            b.SetResourceReference(Border.BorderBrushProperty, "Line2");
            _allowList.Children.Add(b);
        }
    }

    void AllowRemove(JsonObject x) => _ = OneClick.Alone("allow_remove " + J.Str(x, "id"), () => AllowRemoveNow(x));

    async Task AllowRemoveNow(JsonObject x)
    {
        var r = await S.Call("allow_remove", x["id"]?.DeepClone());
        if (J.IsErr(r)) { S.Notice("medium", "Could not remove it: " + J.ErrText(r)); return; }
        if (S.State != null) S.State["allowed"] = r["allowed"]?.DeepClone();
        RenderAllowed();
        S.Notice("info", Fmt.BaseOf(J.Str(x, "path")) + " is no longer allowed. It is checked again from the next scan.");
    }

    void AllowFolder() => _ = OneClick.Alone("allow_folder", AllowFolderNow);

    async Task AllowFolderNow()
    {
        var r = await S.Call("allow_folder");
        if (J.IsErr(r)) { if (J.Str(r, "error") != "cancelled") S.Notice("medium", "Could not allow the folder: " + J.ErrText(r)); return; }
        if (S.State != null) S.State["allowed"] = r["allowed"]?.DeepClone();
        RenderAllowed();
        S.Notice("low", "Allowed the folder " + J.Str(J.Obj(r, "entry"), "path") + ".");
    }

    // ================================================================= Appearance

    readonly List<RadioButton> _looks = new(), _accents = new();
    FrameworkElement _accentRow = null!;

    void BuildAppearance()
    {
        var f = Section("Appearance");
        var pick = new WrapPanel();
        foreach (var (key, name) in new[] { ("terminal", "Terminal"), ("windows", "Windows"), ("glass", "Glass"), ("modern", "Modern"), ("legacy", "Legacy") })
        {
            var rb = ThemeRadio(key, name);
            rb.Margin = new Thickness(0, 0, 16, 8);
            _looks.Add(rb);
            pick.Children.Add(rb);
        }
        AutomationProperties.SetName(pick, "Look");
        WideRow(f, "Look", new[]
        {
            "Terminal shows at work what Ellis is checking: a live log, letters of one width, thin rules. Windows looks like Windows 11's own apps. Both follow Windows' light or dark mode. Glass lays see-through cards over a soft light, Modern is dark and compact, Legacy is the original paper look. You see it straight away; **Apply changes** keeps it.",
        }, pick);
        var colours = new WrapPanel { MaxWidth = 280, HorizontalAlignment = HorizontalAlignment.Left };
        foreach (var a in Theme.Accents)
        {
            var rb = AccentRadio(a.key, a.name, a.rust);
            _accents.Add(rb);
            colours.Children.Add(rb);
        }
        AutomationProperties.SetName(colours, "Colour");
        Row(f, "What Ellis shows", new[]
        {
            "The simple view leaves out what needs some knowledge: points, fingerprints, two pages of the menu and some settings, as long as they are unchanged. It never hides a risk, and Ellis protects in the same way.",
        }, Sel("ui_view", "What Ellis shows", ("simple", "Simple view"), ("full", "Everything")));
        _accentRow = Row(f, "Colour", new[]
        {
            "The main button, the open page and links. Red, orange, yellow and green beside a result always mean its risk.",
        }, colours);
        Row(f, "Text size", new[]
        {
            "Makes the text, and everything around it, larger. You see it straight away; **Apply changes** keeps it. Larger text that is set in Windows (Settings > Accessibility > Text size) counts here too. On a small screen, Ellis grows only as far as its pages still fit.",
        }, Sel("ui_size", "Text size", TextSize.All.Select(x => (x.key, x.name)).ToArray()));
        Row(f, "Show Akari", new[] { "Ellis's figure, at the foot of the menu, on the scan screen and in the opening. She shows what Ellis is doing and changes nothing." }, Chk("ui_buddy", "Show Akari"));
    }

    /// <summary>Scrolls to the looks.</summary>
    public void ShowAppearance() => Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, new Action(() => ScrollToCenter(_accentRow)));

    RadioButton AccentRadio(string value, string name, string hex)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal };
        var dot = new System.Windows.Shapes.Ellipse { Width = 14, Height = 14, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center, Fill = (Brush)new BrushConverter().ConvertFromString(hex)! };
        row.Children.Add(dot);
        row.Children.Add(new TextBlock { Text = name, VerticalAlignment = VerticalAlignment.Center });
        var rb = new RadioButton { Content = row, GroupName = "settings-ui-accent", Tag = value, Width = 120, Margin = new Thickness(0, 0, 18, 6) };
        AutomationProperties.SetName(rb, name);
        rb.Checked += (_, _) => { if (!_sync) Pending.Stage("ui_accent", value); };
        return rb;
    }

    RadioButton ThemeRadio(string value, string name)
    {
        var sp = new StackPanel();
        sp.Children.Add(ThemePreview(value));
        var t = Ui.T(name, null, 14, "Ink2");
        t.Margin = new Thickness(1, 6, 0, 0);
        sp.Children.Add(t);
        var rb = new RadioButton { Content = sp, GroupName = "settings-ui-theme", Tag = value };
        AutomationProperties.SetName(rb, name);
        rb.Checked += (_, _) =>
        {
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink"); t.FontWeight = FontWeights.SemiBold;
            if (!_sync) Pending.Stage("ui_theme", value);       // like every other setting, the new look waits for Apply changes
        };
        rb.Unchecked += (_, _) => { t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2"); t.FontWeight = FontWeights.Normal; };
        return rb;
    }

    /// <summary>The little drawings of each look (.tp-modern / .tp-legacy). Fixed colours: they show the other look too.</summary>
    static FrameworkElement ThemePreview(string look)
    {
        bool modern = look == "modern", windows = look == "windows";
        static SolidColorBrush B(string hex) => (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
        var c = new Canvas { Width = 126, Height = 70, ClipToBounds = true };
        void R(double l, double t, double w, double h, string fill, double round = 0)
        {
            var r = new System.Windows.Shapes.Rectangle { Width = w, Height = h, RadiusX = round, RadiusY = round, Fill = B(fill) };
            Canvas.SetLeft(r, l); Canvas.SetTop(r, t); c.Children.Add(r);
        }
        if (look == "terminal")
        {
            // the left half as in dark, the right half as in light mode
            c.Background = B("#0b0a09");
            R(63, 0, 63, 70, "#f5f5f2"); R(25, 0, 1, 70, "#302b22");
            R(5, 11, 2, 7, "#ffb000"); R(10, 13, 10, 2, "#f0eadd"); R(10, 21, 8, 2, "#9a9181"); R(10, 29, 11, 2, "#9a9181"); R(10, 37, 7, 2, "#9a9181");
            R(32, 10, 31, 4, "#4fd67a"); R(63, 10, 12, 4, "#17692b"); R(32, 18, 31, 1, "#3a3429"); R(63, 18, 56, 1, "#c4c1b7");
            double[] bars = { 2, 2, 3, 2, 5, 8, 11, 9, 13, 10, 6, 12 };
            for (int i = 0; i < bars.Length; i++) { double x = 32 + i * 7.4; R(x, 35 - bars[i], 5, bars[i], x < 60 ? i == 11 ? "#ffb000" : "#a87708" : i == 11 ? "#8a5000" : "#b98f58"); }
            for (int i = 0; i < 4; i++)
            {
                double y = 41 + i * 6;
                R(32, y, 9, 2, "#9a9181"); R(45, y, 18, 2, "#bdb4a4"); R(63, y, 4 + i * 5, 2, "#55524b"); R(104, y, 15, 2, i == 2 ? "#96390a" : "#17692b");
            }
            R(32, 64, 4, 5, "#ffb000");
        }
        else if (windows)
        {
            // the left half as in light, the right half as in dark mode
            c.Background = B("#f3f3f3");
            R(20, 6, 43, 64, "#f9f9f9"); R(63, 0, 63, 70, "#202020"); R(63, 6, 63, 64, "#272727");
            R(4, 12, 12, 7, "#e2e2e2", 1); R(4, 13, 1.5, 5, "#b84600"); R(6, 25, 9, 2, "#9a9a9a"); R(6, 33, 9, 2, "#9a9a9a"); R(6, 41, 9, 2, "#9a9a9a");
            R(27, 14, 36, 20, "#ffffff"); R(63, 14, 56, 20, "#323232"); R(32, 20, 8, 8, "#0f7b0f", 4); R(44, 19, 19, 3, "#1b1b1b"); R(44, 25, 19, 2, "#9a9a9a");
            R(63, 19, 12, 3, "#ffffff"); R(63, 25, 8, 2, "#a8a8a8"); R(94, 20, 20, 8, "#ff7a2f", 1.5);
            R(27, 40, 36, 11, "#ffffff"); R(63, 40, 56, 11, "#323232"); R(32, 44.5, 24, 2, "#9a9a9a"); R(104, 44.5, 10, 2, "#a8a8a8");
            R(27, 52, 36, 11, "#ffffff"); R(63, 52, 56, 11, "#323232"); R(32, 56.5, 18, 2, "#9a9a9a"); R(104, 56.5, 10, 2, "#a8a8a8");
        }
        else if (modern)
        {
            c.Background = B("#131518");
            R(0, 0, 28, 70, "#0d0f11"); R(4, 12, 20, 7, "#23272c", 2); R(7, 24, 14, 2, "#424a53"); R(7, 31, 14, 2, "#424a53"); R(7, 38, 14, 2, "#424a53");
            R(35, 8, 84, 32, "#1a1d21", 4);
            R(41, 14, 10, 10, "#23483a", 5); R(56, 15, 30, 4, "#eceff2", 2); R(56, 22, 20, 2, "#aab3bc"); R(41, 30, 26, 6, "#ff7a2f", 2);
            R(35, 46, 84, 17, "#1a1d21", 4); R(41, 53, 40, 2, "#424a53");
        }
        else if (look == "glass")
        {
            c.Background = new LinearGradientBrush((Color)ColorConverter.ConvertFromString("#5a3420"), (Color)ColorConverter.ConvertFromString("#33214d"), 35);
            R(0, 0, 28, 70, "#40000000"); R(4, 12, 20, 7, "#40ffffff", 3.5); R(7, 24, 14, 2, "#70ffffff"); R(7, 31, 14, 2, "#70ffffff"); R(7, 38, 14, 2, "#70ffffff");
            R(35, 8, 84, 32, "#26ffffff", 7); R(38, 8, 78, 1, "#80ffffff");
            R(41, 14, 10, 10, "#605fe0a6", 5); R(56, 15, 30, 4, "#f4f6f9", 2); R(56, 22, 20, 2, "#c0c8d2"); R(41, 30, 26, 6, "#ff9d62", 3);
            R(35, 46, 84, 17, "#26ffffff", 7); R(38, 46, 78, 1, "#80ffffff"); R(41, 53, 40, 2, "#90ffffff");
        }
        else
        {
            c.Background = B("#f6f4ef");
            R(26, 0, 1, 70, "#dcd8cf"); R(0, 14, 2, 6, "#b4471f");
            var big = new TextBlock { Text = "74", FontSize = 20, FontWeight = FontWeights.SemiBold, Foreground = B("#1d1d1b"), FontFamily = new FontFamily("Segoe UI Variable Display, Segoe UI") };
            Canvas.SetLeft(big, 34); Canvas.SetTop(big, 5); c.Children.Add(big);
            R(64, 22, 52, 1, "#8a877f"); R(100, 17, 2, 6, "#b4471f");
            R(34, 40, 82, 1, "#dcd8cf"); R(34, 48, 82, 1, "#dcd8cf");
            R(34, 58, 50, 2, "#b4471f");
        }
        return new Border { BorderThickness = new Thickness(1), BorderBrush = B(look == "terminal" ? "#5f5645" : windows ? "#b0b0b0" : modern ? "#2b3036" : look == "glass" ? "#6a5a70" : "#dcd8cf"), Child = c, ClipToBounds = true };
    }

    void RenderThemePick()
    {
        // (Theme says what is on show: a look that waits for Apply changes, or the usual one when the saved one is not known)
        bool was = _sync;
        _sync = true;
        foreach (var x in _looks) x.IsChecked = (string)x.Tag == Theme.Current;
        foreach (var x in _accents) x.IsChecked = (string)x.Tag == Theme.Accent;
        _accentRow.Visibility = Theme.IsModern ? Visibility.Visible : Visibility.Collapsed;
        _sync = was;
    }

    // ================================================================= Data

    TextBox _appDir = null!, _log = null!;
    Button _showLog = null!;

    void BuildData()
    {
        var f = Section("Data");
        _appDir = new TextBox { IsReadOnly = true, Height = double.NaN, BorderThickness = new Thickness(0), Background = Brushes.Transparent, Padding = new Thickness(0), FontFamily = Ui.Mono, FontSize = 12, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetName(_appDir, "Data folder");
        _showLog = Small("Show recent log", ToggleLog);
        var ctl = new StackPanel();
        _appDir.Margin = new Thickness(0, 0, 0, 8);
        ctl.Children.Add(_appDir);
        ctl.Children.Add(Ui.Row(Small("Open folder", () => OpenFolder("data")), Small("Open log file", () => OpenFolder("log")), _showLog));
        Row(f, "Data folder", new[] { "Settings, the event log, the history, quarantine, your lists and more. The privacy page (About, below) lists all of it. The log can hold file names, addresses and command lines: if other people use this PC, tell them, and look it over before you share it." }, ctl);
        _log = new TextBox
        {
            IsReadOnly = true, Height = double.NaN, MaxHeight = 280, FontFamily = Ui.Mono, FontSize = 12, Padding = new Thickness(8),
            TextWrapping = TextWrapping.NoWrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalContentAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 12, 0, 0), Visibility = Visibility.Collapsed,
        };
        AutomationProperties.SetName(_log, "Recent log");
        f.Children.Add(_log);
        Row(f, "Settings file", new[]
        {
            "Save these settings to a file, or load them from one, for example to set up another PC the same way. API keys and the allow list are never included.",
        }, Ui.Row(Small("Export settings…", ExportSettings), Small("Import settings…", ImportSettings)));
    }

    async void OpenFolder(string which)
    {
        var r = await S.Call("open_folder", which);
        if (J.IsErr(r)) S.Notice("medium", "Could not open the folder: " + J.ErrText(r));
    }

    async void ToggleLog()
    {
        if (_log.Visibility == Visibility.Visible)
        {
            _log.Visibility = Visibility.Collapsed;
            _showLog.Content = "Show recent log";
            AutomationProperties.SetItemStatus(_showLog, "collapsed");
            return;
        }
        var r = await S.Call("read_log", 200);
        _log.Text = r is JsonArray a ? (a.Count > 0 ? string.Join("\n", a.Select(x => x?.ToString() ?? "")) : "The log is empty.") : "Could not read the log: " + J.ErrText(r);
        _log.Visibility = Visibility.Visible;
        _showLog.Content = "Hide log";
        AutomationProperties.SetItemStatus(_showLog, "expanded");
        _log.UpdateLayout();
        _log.ScrollToEnd();
    }

    async void ExportSettings()
    {
        var r = await S.Call("settings_export");
        if (J.IsOk(r)) S.Notice("info", "Settings saved to " + J.Str(r, "path") + ". API keys and the allow list are not in the file.");
        else if (J.Str(r, "error") != "cancelled") S.Notice("medium", J.ErrText(r));
    }

    static string SettingWord(JsonNode? v)
    {
        if (v is JsonValue jv)
        {
            if (jv.TryGetValue(out bool b)) return b ? "on" : "off";
            if (jv.TryGetValue(out string? s)) return s == "" ? "(empty)" : s ?? "";
        }
        return v?.ToJsonString() ?? "null";
    }

    async void ImportSettings()
    {
        var r = await S.Call("settings_import_pick");
        if (J.IsErr(r)) { if (J.Str(r, "error") != "cancelled") S.Notice("medium", J.ErrText(r)); return; }
        var changes = J.Arr(r, "changes").OfType<JsonArray>().ToList();
        var skipped = J.Arr(r, "skipped");
        if (changes.Count == 0) { S.Notice("info", "That file has the same settings you already use, so nothing was changed."); return; }
        var lowered = J.Arr(r, "weaker").Select(x => x?.ToString() ?? "").ToList();
        bool noStart = lowered.Contains("start_with_windows");
        int weaker = lowered.Count(k => k != "start_with_windows");
        var list = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
        foreach (var c in changes.Take(40))
        {
            var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14, Margin = new Thickness(0, 1, 0, 1) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            t.Inlines.Add(new Run(c.Count > 0 ? c[0]?.ToString() ?? "" : "") { FontFamily = Ui.Mono, FontSize = 12 });
            t.Inlines.Add(new Run(" " + SettingWord(c.Count > 1 ? c[1] : null) + " → " + SettingWord(c.Count > 2 ? c[2] : null)));
            list.Children.Add(t);
        }
        var ok = await Ui.Confirm("Change " + Fmt.Plural(changes.Count, "setting") + " from this file?", new object?[]
        {
            weaker > 0 ? Ui.P("This file switches off or weakens " + Fmt.Plural(weaker, "protection") + ". Only go on if that is what you want.", "Critical") : null,
            noStart ? Ui.P("Ellis will no longer start with Windows: after your next sign-in it protects nothing until you open it.", "Critical") : null,
            list,
            skipped.Count > 0 ? Ui.P(Fmt.Plural(skipped.Count, "entry", "entries") + " in the file will be ignored (not a setting this version knows, or not a valid value).", "Ink3") : null,
        }, "Change settings", danger: lowered.Count > 0, focusCancel: true);
        if (!ok) return;
        var a = await S.Call("settings_import_apply");
        if (J.IsErr(a)) { S.Notice("medium", J.ErrText(a)); return; }
        await S.RefreshState();
        S.Mark("settings", "realtime", "side", "overview");
        var failed = J.Arr(a, "failed").Select(x => x?.ToString() ?? "").ToList();
        S.Notice(failed.Count > 0 ? "medium" : "info", Fmt.Plural(J.Arr(a, "applied").Count, "setting") + " changed." + (failed.Count > 0 ? " Not changed: " + string.Join(", ", failed) + "." : ""));
    }

    // ================================================================= About

    StackPanel _aboutFacts = null!;
    TextBox _licences = null!;
    bool _aboutLoaded;

    void BuildAbout()
    {
        var page = new StackPanel();
        var host = new Border { Child = page };
        NewPart("About", host).Rows.Add(("About", host));           // one part, without rows to choose from
        _aboutFacts = new StackPanel { Margin = new Thickness(0, 0, 0, 14) };
        page.Children.Add(_aboutFacts);
        TextBlock Indep(string text)
        {
            var t = Ui.T(text, null, 12, "Ink2");
            t.MaxWidth = 520;
            t.HorizontalAlignment = HorizontalAlignment.Left;
            t.Margin = new Thickness(0, 0, 0, 14);
            return t;
        }
        page.Children.Add(Indep("Ellis is free software under the GNU General Public License v3.0 or later, and comes with no warranty. It is a second opinion, not a replacement for your antivirus: keep Microsoft Defender switched on. The terms of use below say what can go wrong and what its authors don't take responsibility for. Microsoft, Microsoft Defender and Windows are trademarks of the Microsoft group of companies; Ellis is not affiliated with or endorsed by Microsoft."));
        var docs = Ui.Row(Small("Terms of use", () => OpenDoc("terms")), Small("Privacy", () => OpenDoc("privacy")), Small("How ratings work", () => OpenDoc("detections")), Small("Licence texts", () => OpenDoc("licence-texts")));
        docs.Margin = new Thickness(0, 0, 0, 14);
        page.Children.Add(docs);
        page.Children.Add(Indep("Akari, whom you can switch on under Appearance, is a character made for Ellis by its author with ChatGPT image generation. The tick logo is original too."));
        page.Children.Add(Indep("Ellis is named after James Ellis, the British engineer who worked out public-key encryption in secret in 1970, years before it was reinvented in public. The app has no connection to him or his family."));
        _licences = new TextBox
        {
            IsReadOnly = true, Height = double.NaN, MaxHeight = 320, FontFamily = Ui.Mono, FontSize = 12, Padding = new Thickness(8), Text = "",
            TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalContentAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 10, 0, 0),
        };
        AutomationProperties.SetName(_licences, "Licences");
        var lic = new Expander { Header = Ui.T("Licences", null, 14, "Rust"), Content = _licences, HorizontalAlignment = HorizontalAlignment.Stretch };
        page.Children.Add(lic);
    }

    async void OpenDoc(string which)
    {
        var r = await S.Call("open_doc", which);
        if (J.IsErr(r) && J.Str(r, "error") != "cancelled") S.Notice("medium", J.ErrText(r));
    }

    /// <summary>loadAbout(): once, when the page is first opened.</summary>
    async Task LoadAbout()
    {
        if (_aboutLoaded) return;
        var a = await S.Call("about");
        if (a is not JsonObject ao || J.IsErr(ao)) return;
        _aboutLoaded = true;
        var rows = new List<(string, object)>();
        void Add(string k, string? v) { if (!string.IsNullOrEmpty(v)) rows.Add((k, v)); }
        static string? NumOr(JsonNode? n, string suffix = "") =>
            n is JsonValue v && v.TryGetValue(out double d) ? Fmt.Num(d) + suffix : n is JsonValue sv && sv.TryGetValue(out string? s) ? s : n?.ToJsonString();
        var ver = J.Str(ao, "version");
        Add("Version", Setup.Inst.Called(ver) is var called && called != ver ? called + " (" + ver + ")" : ver);
        Add("Detection rules", NumOr(ao["engine_rules"]));
        Add("Known-bad list", NumOr(ao["known_bad_entries"], " entries"));
        Add("Python", J.Str(ao, "python"));
        Add("Publisher", Setup.Inst.Publisher);
        Add("Copyright", "Copyright (C) 2026 " + Setup.Inst.Publisher);
        _aboutFacts.Children.Clear();
        _aboutFacts.Children.Add(Ui.Facts(rows, 150));
        _licences.Text = J.Str(ao, "licenses_text") is { Length: > 0 } lt ? lt : "No licence text available.";
    }
}
